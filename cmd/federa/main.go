// Command federa maps workload identity federation across clouds.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/vmsilvamolina/federa/internal/collect"
	"github.com/vmsilvamolina/federa/internal/fed"
	"github.com/vmsilvamolina/federa/internal/graph"
	"github.com/vmsilvamolina/federa/internal/perm"
	"github.com/vmsilvamolina/federa/internal/policy"
	"github.com/vmsilvamolina/federa/internal/report"
	"github.com/vmsilvamolina/federa/internal/snapshot"
	"github.com/vmsilvamolina/federa/internal/version"
)

const usage = `federa — what can this workload become, across clouds?

Commands:
  collect     Export live federation config with kubectl/aws/gcloud/az (read-only)
  scan        Report federation findings; with -sub, test one token everywhere
  can-become  Cloud principals a Kubernetes service account can become
  who-can     Kubernetes service accounts that can become a cloud principal
  impact      What each federated principal can do, and which workloads can become it
  graph       Render the identity graph (Mermaid, Graphviz DOT, JSON)
  policy      Generate Kyverno policies that keep the findings from coming back
  version     Print the version

Run 'federa <command> -h' for flags.

Exit codes: 0 clean, 3 findings / matches, 1 error, 2 usage.
`

const inputsHelp = `
Inputs: snapshot DIRs (from 'federa collect' or hand-made, with k8s/, spire/,
aws/, aws/providers/, gcp/, gcp/providers/, azure/ and */permissions/
subfolders) and/or single files:
  --k8s F --spire F --aws F --gcp F --gcp-provider F --azure F
`

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	cmds := map[string]func(context.Context, []string, io.Writer, io.Writer) int{
		"collect":    runCollect,
		"scan":       runScan,
		"can-become": runCanBecome,
		"who-can":    runWhoCan,
		"impact":     runImpact,
		"graph":      runGraph,
		"policy":     runPolicy,
	}
	name := os.Args[1]
	if name == "version" || name == "--version" {
		fmt.Println("federa", version.String())
		return
	}
	if name == "-h" || name == "--help" || name == "help" {
		fmt.Print(usage)
		return
	}
	cmd, ok := cmds[name]
	if !ok {
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", name, usage)
		os.Exit(2)
	}
	os.Exit(cmd(ctx, os.Args[2:], os.Stdout, os.Stderr))
}

// parseInterleaved parses flags that may appear before or after positional args.
func parseInterleaved(fl *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fl.Parse(args); err != nil {
			return nil, err
		}
		if fl.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, fl.Arg(0))
		args = fl.Args()[1:]
	}
}

type inputFlags struct{ files snapshot.Files }

func (in *inputFlags) register(fl *flag.FlagSet) {
	fl.Var((*multiFlag)(&in.files.K8s), "k8s", "cluster snapshot file")
	fl.Var((*multiFlag)(&in.files.AWS), "aws", "IAM role / trust policy file")
	fl.Var((*multiFlag)(&in.files.GCP), "gcp", "service account IAM policy file")
	fl.Var((*multiFlag)(&in.files.GCPProviders), "gcp-provider", "WIF provider(s) file")
	fl.Var((*multiFlag)(&in.files.Azure), "azure", "federated credentials file")
	fl.Var((*multiFlag)(&in.files.SPIRE), "spire", "SPIRE snapshot file (issuer + registration entries)")
}

func (in *inputFlags) load(dirs []string, errOut io.Writer) (*snapshot.Snapshot, bool) {
	for _, d := range dirs {
		if err := in.files.Discover(d); err != nil {
			fmt.Fprintln(errOut, err)
			return nil, false
		}
	}
	if in.files.Empty() {
		fmt.Fprint(errOut, "no inputs: pass a snapshot directory or files\n"+inputsHelp)
		return nil, false
	}
	snap, err := snapshot.Load(in.files)
	if err != nil {
		// Partial load: warn and continue with what parsed.
		fmt.Fprintln(errOut, "warning:", err)
	}
	return snap, true
}

func newFlagSet(name, synopsis string, errOut io.Writer) *flag.FlagSet {
	fl := flag.NewFlagSet(name, flag.ContinueOnError)
	fl.SetOutput(errOut)
	fl.Usage = func() {
		fmt.Fprintf(errOut, "Usage: federa %s %s\n\n", name, synopsis)
		fl.PrintDefaults()
		if name != "collect" {
			fmt.Fprint(errOut, inputsHelp)
		}
	}
	return fl
}

// ---- collect ----

func runCollect(ctx context.Context, args []string, out, errOut io.Writer) int {
	fl := newFlagSet("collect", "-out DIR [--context C]... [--aws-profile P]... [--gcp-project P]... [--azure-subscription S]...", errOut)
	var opts collect.Options
	fl.StringVar(&opts.Out, "out", "", "snapshot directory to write (required)")
	fl.Var((*multiFlag)(&opts.K8sContexts), "context", "kubectl context to collect (repeatable)")
	fl.Var((*multiFlag)(&opts.AWSProfiles), "aws-profile", "AWS CLI profile (repeatable; 'default' for default credentials)")
	fl.Var((*multiFlag)(&opts.GCPProjects), "gcp-project", "GCP project ID (repeatable)")
	fl.Var((*multiFlag)(&opts.AzureSubscriptions), "azure-subscription", "Azure subscription ID or name (repeatable)")
	fl.BoolVar(&opts.AzureApps, "azure-apps", false, "also scan Entra app registrations (slow in large tenants)")
	perms := fl.Bool("permissions", true, "also collect what the federated principals can do (IAM policies, project IAM policy, role assignments) for their impact")
	var sp collect.SPIRETarget
	var spClusters multiFlag
	fl.StringVar(&sp.Context, "spire-context", "", "kube context where spire-server runs")
	fl.StringVar(&sp.Issuer, "spire-issuer", "", "SPIRE OIDC Discovery Provider issuer URL (required with --spire-context)")
	fl.StringVar(&sp.Namespace, "spire-namespace", "", "spire-server namespace (default: the namespace of the spire-server pod, else spire-server)")
	fl.StringVar(&sp.Pod, "spire-pod", "spire-server-0", "spire-server pod")
	fl.StringVar(&sp.Container, "spire-container", "spire-server", "spire-server container")
	fl.Var(&spClusters, "spire-cluster", "kube context attested by this SPIRE server (repeatable; default: --spire-context)")
	if _, err := parseInterleaved(fl, args); err != nil {
		return 2
	}
	if opts.Out == "" {
		fmt.Fprintln(errOut, "-out is required")
		return 2
	}
	if sp.Context != "" {
		if sp.Issuer == "" {
			fmt.Fprintln(errOut, "--spire-issuer is required with --spire-context")
			return 2
		}
		sp.Clusters = spClusters
		opts.SPIRE = append(opts.SPIRE, sp)
	}
	if len(opts.K8sContexts)+len(opts.AWSProfiles)+len(opts.GCPProjects)+len(opts.AzureSubscriptions)+len(opts.SPIRE) == 0 {
		fmt.Fprintln(errOut, "nothing to collect: pass --context, --aws-profile, --gcp-project, --azure-subscription or --spire-context")
		return 2
	}
	for i, p := range opts.AWSProfiles {
		if p == "default" {
			opts.AWSProfiles[i] = ""
		}
	}
	opts.SkipPermissions = !*perms
	opts.Log = errOut
	man, err := collect.Collect(ctx, opts)
	fmt.Fprintf(out, "Snapshot written to %s: %d sources, %d federated principals.\n", opts.Out, len(man.Sources), len(man.Principals))
	if err != nil {
		fmt.Fprintf(errOut, "%d source(s) failed; see %s/_meta/manifest.json\n", len(man.Errors), opts.Out)
		return 1
	}
	return 0
}

// ---- scan ----

func runScan(_ context.Context, args []string, out, errOut io.Writer) int {
	fl := newFlagSet("scan", "[DIR...] [-sub SUBJECT [-issuer ISSUER] [-aud AUDIENCE]] [-all] [-o table|json]", errOut)
	var in inputFlags
	in.register(fl)
	sub := fl.String("sub", "", "token subject to test, e.g. system:serviceaccount:ns:sa or spiffe://td/...")
	issuer := fl.String("issuer", "", "token issuer (without it every issuer is assumed)")
	aud := fl.String("aud", "", "token audience (default: each cloud's default)")
	all := fl.Bool("all", false, "also list principals the subject cannot become")
	format := fl.String("o", "table", "output: table|json|sarif|policyreport")
	blast := fl.Int("blast-radius", 5, "FED006: max service accounts that may reach one principal")
	exitZero := fl.Bool("exit-zero", false, "exit 0 even with findings (e.g. to upload SARIF in CI)")
	dirs, err := parseInterleaved(fl, args)
	if err != nil {
		return 2
	}
	snap, ok := in.load(dirs, errOut)
	if !ok {
		return 2
	}

	findings := snap.Findings()
	// Graph checks (FED004/005/006/008) need cluster snapshots.
	findings = append(findings, snap.GraphFindings(snap.Graph(), snapshot.GraphOptions{BlastRadius: *blast})...)
	sortFindings(findings)
	tok := fed.Token{Issuer: *issuer, Sub: *sub, Aud: *aud}
	var accesses []fed.Access
	if *sub != "" {
		accesses = snap.Evaluate(tok)
		sortAccesses(accesses)
		if !*all {
			accesses = withoutDenied(accesses)
		}
	}

	switch *format {
	case "sarif":
		if err := report.SARIF(out, findings, snap.SourceOf); err != nil {
			fmt.Fprintln(errOut, err)
			return 1
		}
	case "policyreport":
		if err := report.PolicyReport(out, findings, report.PolicyReportOptions{}); err != nil {
			fmt.Fprintln(errOut, err)
			return 1
		}
	case "json":
		res := map[string]any{"findings": findings}
		if *sub != "" {
			res["query"] = tok
			res["access"] = accesses
		}
		writeJSON(out, res)
	case "table":
		printFindings(out, findings)
		if *sub != "" {
			who := *issuer
			if who == "" {
				who = "any issuer"
			}
			fmt.Fprintf(out, "\n%s (%s) can become:\n", *sub, who)
			printAccesses(out, accesses)
		}
	default:
		fmt.Fprintf(errOut, "unknown output %q\n", *format)
		return 2
	}
	if len(findings) > 0 && !*exitZero {
		return 3
	}
	return 0
}

// ---- can-become / who-can ----

func runCanBecome(_ context.Context, args []string, out, errOut io.Writer) int {
	fl := newFlagSet("can-become", "[DIR...] -sa [CLUSTER/]NAMESPACE/NAME|spiffe://... [-o table|json]", errOut)
	var in inputFlags
	in.register(fl)
	ref := fl.String("sa", "", "service account (cluster/ns/name, ns/name, system:serviceaccount:ns:name) or SPIFFE ID")
	format := fl.String("o", "table", "output: table|json")
	dirs, err := parseInterleaved(fl, args)
	if err != nil {
		return 2
	}
	if *ref == "" {
		fmt.Fprintln(errOut, "-sa is required")
		return 2
	}
	snap, ok := in.load(dirs, errOut)
	if !ok {
		return 2
	}
	if len(snap.Clusters) == 0 && len(snap.SPIRE) == 0 {
		fmt.Fprintln(errOut, "no cluster (k8s/) or SPIRE (spire/) snapshots: run 'federa collect --context ...' or use 'scan -sub'")
		return 2
	}
	g := snap.Graph()
	ids := snapshot.ResolveSA(g, *ref)
	if len(ids) == 0 {
		fmt.Fprintf(errOut, "service account or SPIFFE ID %q not found\n", *ref)
		return 1
	}
	return printReach(out, *format, ids, func(id string) []snapshot.Reach { return snapshot.CanBecome(g, id) }, "can become", g)
}

func runWhoCan(_ context.Context, args []string, out, errOut io.Writer) int {
	fl := newFlagSet("who-can", "[DIR...] -principal [CLOUD:]NAME [-o table|json]", errOut)
	var in inputFlags
	in.register(fl)
	ref := fl.String("principal", "", "cloud principal: aws:role, gcp:sa-email, azure:identity (or bare name)")
	format := fl.String("o", "table", "output: table|json")
	dirs, err := parseInterleaved(fl, args)
	if err != nil {
		return 2
	}
	if *ref == "" {
		fmt.Fprintln(errOut, "-principal is required")
		return 2
	}
	snap, ok := in.load(dirs, errOut)
	if !ok {
		return 2
	}
	if len(snap.Clusters) == 0 && len(snap.SPIRE) == 0 {
		fmt.Fprintln(errOut, "no cluster (k8s/) or SPIRE (spire/) snapshots: who-can needs identities to test")
		return 2
	}
	g := snap.Graph()
	ids := snapshot.ResolvePrincipal(g, *ref)
	if len(ids) == 0 {
		fmt.Fprintf(errOut, "principal %q not found\n", *ref)
		return 1
	}
	return printReach(out, *format, ids, func(id string) []snapshot.Reach { return snapshot.WhoCan(g, id) }, "can be assumed by", g)
}

// ---- impact ----

func runImpact(_ context.Context, args []string, out, errOut io.Writer) int {
	fl := newFlagSet("impact", "[DIR...] [-min none|limited|data|privesc|admin] [-o table|json]", errOut)
	var in inputFlags
	in.register(fl)
	minFlag := fl.String("min", "data", "only principals at or above this impact")
	format := fl.String("o", "table", "output: table|json")
	dirs, err := parseInterleaved(fl, args)
	if err != nil {
		return 2
	}
	min, err := perm.ParseTier(*minFlag)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	if *format != "table" && *format != "json" {
		fmt.Fprintf(errOut, "unknown output %q\n", *format)
		return 2
	}
	snap, ok := in.load(dirs, errOut)
	if !ok {
		return 2
	}
	g := snap.Graph()
	imps := snap.Impacts()

	type row struct {
		Principal     string       `json:"principal"`
		Impact        perm.Tier    `json:"impact"`
		Grants        []perm.Grant `json:"grants,omitempty"`
		ReachableFrom []string     `json:"reachableFrom"`
	}
	var rows []row
	unknown := 0
	reached := false
	for _, id := range g.NodesOfKind(graph.KindCloudPrincipal) {
		im, ok := imps[id]
		if !ok {
			unknown++
			continue
		}
		if im.Tier < min {
			continue
		}
		from := []string{}
		seen := map[string]bool{}
		for _, r := range snapshot.WhoCan(g, id) {
			if !seen[r.Node] {
				seen[r.Node] = true
				from = append(from, r.Node)
			}
		}
		reached = reached || len(from) > 0
		rows = append(rows, row{Principal: id, Impact: im.Tier, Grants: im.Grants, ReachableFrom: from})
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Impact != rows[j].Impact {
			return rows[i].Impact > rows[j].Impact
		}
		if len(rows[i].ReachableFrom) != len(rows[j].ReachableFrom) {
			return len(rows[i].ReachableFrom) > len(rows[j].ReachableFrom)
		}
		return rows[i].Principal < rows[j].Principal
	})
	if unknown > 0 {
		fmt.Fprintf(errOut, "%d principal(s) without collected permissions: impact unknown\n", unknown)
	}

	if *format == "json" {
		if rows == nil {
			rows = []row{}
		}
		writeJSON(out, rows)
	} else if len(rows) == 0 {
		fmt.Fprintf(out, "No principals with impact %s or above.\n", min)
	} else {
		tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "IMPACT\tPRINCIPAL\tREACHABLE FROM\tPERMISSIONS")
		for _, r := range rows {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.Impact, r.Principal, describeReach(g, r.ReachableFrom),
				perm.Impact{Tier: r.Impact, Grants: r.Grants}.Summary())
		}
		tw.Flush()
	}
	if reached {
		return 3
	}
	return 0
}

// describeReach counts the service accounts and SPIFFE IDs in ids.
func describeReach(g *graph.Graph, ids []string) string {
	if len(ids) == 0 {
		return "-"
	}
	var sas, spiffe int
	for _, id := range ids {
		if g.Nodes[id].Kind == graph.KindSPIFFEID {
			spiffe++
		} else {
			sas++
		}
	}
	plural := func(n int, one string) string {
		if n == 1 {
			return "1 " + one
		}
		return fmt.Sprintf("%d %ss", n, one)
	}
	var parts []string
	if sas > 0 {
		parts = append(parts, plural(sas, "service account"))
	}
	if spiffe > 0 {
		parts = append(parts, plural(spiffe, "SPIFFE ID"))
	}
	return strings.Join(parts, ", ")
}

func printReach(out io.Writer, format string, ids []string, query func(string) []snapshot.Reach, verb string, g *graph.Graph) int {
	type result struct {
		Node    string           `json:"node"`
		Results []snapshot.Reach `json:"results"`
	}
	var results []result
	matches := 0
	for _, id := range ids {
		rs := query(id)
		matches += len(rs)
		results = append(results, result{Node: id, Results: rs})
	}

	if format == "json" {
		writeJSON(out, results)
	} else {
		for i, r := range results {
			if i > 0 {
				fmt.Fprintln(out)
			}
			head := r.Node
			if attrs := g.Nodes[r.Node].Attrs; attrs["impact"] != "" {
				head += " (impact " + attrs["impact"] + ")"
			}
			fmt.Fprintf(out, "%s %s:\n", head, verb)
			if len(r.Results) == 0 {
				fmt.Fprintln(out, "  nothing")
				continue
			}
			tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "  VERDICT\tNODE\tIMPACT\tTHROUGH\tAUDIENCES\tVIA\tNOTE")
			for _, x := range r.Results {
				through := x.Through
				if through == "" {
					through = "-"
				}
				impact := x.Impact
				if impact == "" {
					impact = "-"
				}
				fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\t%s\n", x.Verdict, x.Node, impact, through, strings.Join(x.Audiences, ","), x.Via, x.Note)
			}
			tw.Flush()
		}
	}
	if matches > 0 {
		return 3
	}
	return 0
}

// ---- graph ----

func runGraph(_ context.Context, args []string, out, errOut io.Writer) int {
	fl := newFlagSet("graph", "[DIR...] [-sa REF]... [-principal REF]... [-o mermaid|dot|json]", errOut)
	var in inputFlags
	in.register(fl)
	var sas, principals multiFlag
	fl.Var(&sas, "sa", "only paths from this service account or SPIFFE ID (repeatable)")
	fl.Var(&principals, "principal", "only paths to this cloud principal (repeatable)")
	format := fl.String("o", "mermaid", "output: mermaid|dot|json")
	dirs, err := parseInterleaved(fl, args)
	if err != nil {
		return 2
	}
	if len(sas) > 0 && len(principals) > 0 {
		fmt.Fprintln(errOut, "use -sa or -principal, not both")
		return 2
	}
	snap, ok := in.load(dirs, errOut)
	if !ok {
		return 2
	}
	full := snap.Graph()

	var seeds []string
	forward := true
	for _, r := range sas {
		ids := snapshot.ResolveSA(full, r)
		if len(ids) == 0 {
			fmt.Fprintf(errOut, "service account or SPIFFE ID %q not found\n", r)
			return 1
		}
		seeds = append(seeds, ids...)
	}
	for _, r := range principals {
		ids := snapshot.ResolvePrincipal(full, r)
		if len(ids) == 0 {
			fmt.Fprintf(errOut, "principal %q not found\n", r)
			return 1
		}
		seeds = append(seeds, ids...)
		forward = false
	}
	g := snapshot.Subgraph(full, seeds, forward)

	// Highlight principals and SPIFFE IDs with high/critical findings.
	all := append(snap.Findings(), snap.GraphFindings(full, snapshot.GraphOptions{})...)
	risky := map[string]bool{}
	for _, f := range all {
		if f.Severity != fed.SevCritical && f.Severity != fed.SevHigh {
			continue
		}
		if f.Cloud == fed.SPIFFE {
			risky[f.Principal] = true
		} else {
			risky[snapshot.PrincipalID(f.Cloud, f.Principal)] = true
		}
	}
	opts := report.GraphOptions{Risky: risky}

	switch *format {
	case "mermaid":
		err = report.Mermaid(out, g, opts)
	case "dot":
		err = report.DOT(out, g, opts)
	case "json":
		writeJSON(out, g)
	default:
		fmt.Fprintf(errOut, "unknown output %q\n", *format)
		return 2
	}
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	return 0
}

// ---- policy ----

func runPolicy(_ context.Context, args []string, out, errOut io.Writer) int {
	fl := newFlagSet("policy", "[DIR...] [-cluster C]... [-mode Audit|Enforce] [-o yaml|json]", errOut)
	var in inputFlags
	in.register(fl)
	var clusters multiFlag
	fl.Var(&clusters, "cluster", "only generate the allowlist policy for this cluster (repeatable; default all)")
	mode := fl.String("mode", "Audit", "Audit (report violations) or Enforce (deny at admission)")
	format := fl.String("o", "yaml", "output: yaml|json")
	blast := fl.Int("blast-radius", 5, "FED006 threshold (only relevant if -block includes FED006)")
	block := fl.String("block", "FED001,FED002", "finding IDs that mark a principal as over-trusted")
	dirs, err := parseInterleaved(fl, args)
	if err != nil {
		return 2
	}
	if *mode != "Audit" && *mode != "Enforce" {
		fmt.Fprintln(errOut, "-mode must be Audit or Enforce")
		return 2
	}
	snap, ok := in.load(dirs, errOut)
	if !ok {
		return 2
	}
	g := snap.Graph()
	findings := append(snap.Findings(), snap.GraphFindings(g, snapshot.GraphOptions{BlastRadius: *blast})...)
	res := policy.Kyverno(snap, g, findings, policy.Options{Mode: *mode, Clusters: clusters, Block: strings.Split(*block, ",")})
	for _, w := range res.Warnings {
		fmt.Fprintln(errOut, "warning:", w)
	}
	if len(res.Policies) == 0 {
		fmt.Fprintln(errOut, "nothing to generate")
		return 0
	}
	switch *format {
	case "yaml":
		err = policy.WriteYAML(out, res.Policies)
	case "json":
		writeJSON(out, obj{"apiVersion": "v1", "kind": "List", "items": res.Policies})
	default:
		fmt.Fprintf(errOut, "unknown output %q\n", *format)
		return 2
	}
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	fmt.Fprintf(errOut, "%d policies generated (mode %s)\n", len(res.Policies), *mode)
	return 0
}

type obj = map[string]any

// ---- output helpers ----

var sevRank = map[fed.Severity]int{fed.SevCritical: 0, fed.SevHigh: 1, fed.SevMedium: 2}
var verdictRank = map[fed.Verdict]int{fed.Allowed: 0, fed.Conditional: 1, fed.Denied: 2}

func sortFindings(fs []fed.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if sevRank[fs[i].Severity] != sevRank[fs[j].Severity] {
			return sevRank[fs[i].Severity] < sevRank[fs[j].Severity]
		}
		if fs[i].Cloud != fs[j].Cloud {
			return fs[i].Cloud < fs[j].Cloud
		}
		return fs[i].Principal < fs[j].Principal
	})
}

func sortAccesses(as []fed.Access) {
	sort.SliceStable(as, func(i, j int) bool {
		if verdictRank[as[i].Verdict] != verdictRank[as[j].Verdict] {
			return verdictRank[as[i].Verdict] < verdictRank[as[j].Verdict]
		}
		if as[i].Cloud != as[j].Cloud {
			return as[i].Cloud < as[j].Cloud
		}
		return as[i].Principal < as[j].Principal
	})
}

func withoutDenied(as []fed.Access) []fed.Access {
	var out []fed.Access
	for _, a := range as {
		if a.Verdict != fed.Denied {
			out = append(out, a)
		}
	}
	return out
}

func writeJSON(out io.Writer, v any) {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func printFindings(out io.Writer, findings []fed.Finding) {
	if len(findings) == 0 {
		fmt.Fprintln(out, "No findings.")
		return
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSEVERITY\tCLOUD\tPRINCIPAL\tMESSAGE")
	for _, f := range findings {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", f.ID, f.Severity, f.Cloud, f.Principal, f.Message)
	}
	tw.Flush()
}

func printAccesses(out io.Writer, accesses []fed.Access) {
	if len(accesses) == 0 {
		fmt.Fprintln(out, "  nothing")
		return
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  VERDICT\tCLOUD\tPRINCIPAL\tVIA\tNOTE")
	for _, a := range accesses {
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\n", a.Verdict, a.Cloud, a.Principal, a.Via, a.Note)
	}
	tw.Flush()
}
