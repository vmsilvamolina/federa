// Command federa maps workload identity federation across clouds.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/vmsilvamolina/federa/internal/aws"
	"github.com/vmsilvamolina/federa/internal/azure"
	"github.com/vmsilvamolina/federa/internal/fed"
	"github.com/vmsilvamolina/federa/internal/gcp"
)

const usage = `federa — what can this workload become, across clouds?

Usage:
  federa scan [DIR...] [--aws F]... [--gcp F]... [--gcp-provider F]... [--azure F]...
              [-sub SUBJECT [-issuer ISSUER] [-aud AUDIENCE]] [-all] [-o table|json]

Inputs (offline exports):
  --aws F           IAM role trust policy (raw, URL-encoded, or 'aws iam get-role' output)
  --gcp F           service account IAM policy ('gcloud iam service-accounts get-iam-policy')
  --gcp-provider F  WIF provider(s) ('gcloud iam workload-identity-pools providers describe|list')
  --azure F         federated identity credentials ('az identity|ad app federated-credential list')
  DIR               directory with aws/, gcp/, gcp/providers/ and azure/ subfolders

  The principal name is the file name without extension.

Query:
  -sub      token subject, e.g. system:serviceaccount:payments:api or spiffe://td/ns/x/sa/y
  -issuer   token issuer (recommended: without it every issuer is assumed)
  -aud      token audience (default: each cloud's default audience)
  -all      also list principals the subject cannot become

Exit codes: 0 clean, 3 findings, 1 error, 2 usage.
`

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "scan":
		os.Exit(runScan(os.Args[2:], os.Stdout, os.Stderr))
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
}

type inputs struct {
	aws, gcp, gcpProviders, azure []string
}

func runScan(args []string, out, errOut io.Writer) int {
	fl := flag.NewFlagSet("scan", flag.ContinueOnError)
	fl.SetOutput(errOut)
	var in inputs
	fl.Var((*multiFlag)(&in.aws), "aws", "")
	fl.Var((*multiFlag)(&in.gcp), "gcp", "")
	fl.Var((*multiFlag)(&in.gcpProviders), "gcp-provider", "")
	fl.Var((*multiFlag)(&in.azure), "azure", "")
	sub := fl.String("sub", "", "")
	issuer := fl.String("issuer", "", "")
	aud := fl.String("aud", "", "")
	all := fl.Bool("all", false, "")
	format := fl.String("o", "table", "")
	fl.Usage = func() { fmt.Fprint(errOut, usage) }

	// Allow flags after positional dirs: parse repeatedly.
	var dirs []string
	rest := args
	for {
		if err := fl.Parse(rest); err != nil {
			return 2
		}
		if fl.NArg() == 0 {
			break
		}
		dirs = append(dirs, fl.Arg(0))
		rest = fl.Args()[1:]
	}
	for _, d := range dirs {
		if err := discover(d, &in); err != nil {
			fmt.Fprintln(errOut, err)
			return 1
		}
	}
	if len(in.aws)+len(in.gcp)+len(in.azure) == 0 {
		fmt.Fprint(errOut, "no inputs\n\n"+usage)
		return 2
	}

	tok := fed.Token{Issuer: *issuer, Sub: *sub, Aud: *aud}
	findings, accesses, err := scan(in, tok)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	if *sub == "" {
		accesses = nil
	}

	sortFindings(findings)
	sortAccesses(accesses)
	if !*all {
		accesses = withoutDenied(accesses)
	}

	if *format == "json" {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		res := map[string]any{"findings": findings}
		if *sub != "" {
			res["query"] = tok
			res["access"] = accesses
		}
		_ = enc.Encode(res)
	} else {
		printTable(out, findings, accesses, tok)
	}

	if len(findings) > 0 {
		return 3
	}
	return 0
}

// discover classifies files under dir by their parent folder name.
func discover(dir string, in *inputs) error {
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || filepath.Ext(p) != ".json" {
			return nil
		}
		parent := filepath.Base(filepath.Dir(p))
		grand := filepath.Base(filepath.Dir(filepath.Dir(p)))
		switch {
		case parent == "providers" && grand == "gcp":
			in.gcpProviders = append(in.gcpProviders, p)
		case parent == "aws":
			in.aws = append(in.aws, p)
		case parent == "gcp":
			in.gcp = append(in.gcp, p)
		case parent == "azure":
			in.azure = append(in.azure, p)
		}
		return nil
	})
}

func principalName(path string) string {
	return strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
}

func scan(in inputs, tok fed.Token) ([]fed.Finding, []fed.Access, error) {
	var findings []fed.Finding
	var accesses []fed.Access
	var errs []error

	for _, f := range in.aws {
		raw, err := os.ReadFile(f)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		p, err := aws.ParseTrustPolicy(string(raw))
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f, err))
			continue
		}
		name := principalName(f)
		findings = append(findings, aws.Analyze(name, p)...)
		accesses = append(accesses, aws.Evaluate(name, p, tok)...)
	}

	var providers []gcp.Provider
	for _, f := range in.gcpProviders {
		raw, err := os.ReadFile(f)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		ps, err := gcp.ParseProviders(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f, err))
			continue
		}
		providers = append(providers, ps...)
	}
	findings = append(findings, gcp.AnalyzeProviders(providers)...)
	for _, f := range in.gcp {
		raw, err := os.ReadFile(f)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		p, err := gcp.ParsePolicy(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f, err))
			continue
		}
		name := principalName(f)
		findings = append(findings, gcp.AnalyzePolicy(name, p, providers)...)
		accesses = append(accesses, gcp.Evaluate(name, p, providers, tok)...)
	}

	for _, f := range in.azure {
		raw, err := os.ReadFile(f)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		cs, err := azure.ParseCredentials(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f, err))
			continue
		}
		name := principalName(f)
		findings = append(findings, azure.Analyze(name, cs)...)
		accesses = append(accesses, azure.Evaluate(name, cs, tok)...)
	}

	return dedupe(findings), accesses, errors.Join(errs...)
}

func dedupe(fs []fed.Finding) []fed.Finding {
	seen := map[fed.Finding]bool{}
	var out []fed.Finding
	for _, f := range fs {
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	return out
}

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

func printTable(out io.Writer, findings []fed.Finding, accesses []fed.Access, tok fed.Token) {
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	if len(findings) == 0 {
		fmt.Fprintln(out, "No findings.")
	} else {
		fmt.Fprintln(tw, "ID\tSEVERITY\tCLOUD\tPRINCIPAL\tMESSAGE")
		for _, f := range findings {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", f.ID, f.Severity, f.Cloud, f.Principal, f.Message)
		}
		tw.Flush()
	}

	if tok.Sub == "" {
		return
	}
	issuer := tok.Issuer
	if issuer == "" {
		issuer = "any issuer"
	}
	fmt.Fprintf(out, "\n%s (%s) can become:\n", tok.Sub, issuer)
	if len(accesses) == 0 {
		fmt.Fprintln(out, "  nothing")
		return
	}
	tw = tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  VERDICT\tCLOUD\tPRINCIPAL\tVIA\tNOTE")
	for _, a := range accesses {
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\n", a.Verdict, a.Cloud, a.Principal, a.Via, a.Note)
	}
	tw.Flush()
}
