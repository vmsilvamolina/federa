// Package policy generates admission policies from a federa snapshot, so the
// problems federa finds cannot be reintroduced through Kubernetes.
//
// Policies are Kyverno ValidatingPolicy resources (policies.kyverno.io/v1,
// CEL), the policy type Kyverno executes since 1.20 removed kyverno.io/v1
// ClusterPolicy execution.
package policy

import (
	"bytes"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/vmsilvamolina/federa/internal/fed"
	"github.com/vmsilvamolina/federa/internal/graph"
	"github.com/vmsilvamolina/federa/internal/snapshot"
	"sigs.k8s.io/yaml"
)

// APIVersion of the generated policies.
const APIVersion = "policies.kyverno.io/v1"

// Options controls policy generation.
type Options struct {
	// Mode is "Audit" (default: violations go to PolicyReports) or
	// "Enforce" (admission requests are denied).
	Mode string
	// Clusters limits the per-cluster allowlist policies; empty = every cluster.
	Clusters []string
	// Block lists the finding IDs that make a principal over-trusted.
	// Default FED001, FED002: defects in the principal's own trust. Graph
	// findings such as FED006 can be caused elsewhere (a shared issuer), so
	// blocking on them would reject the principal's legitimate users.
	Block []string
}

// Annotation keys per cloud.
var annotationKey = map[fed.Cloud]string{
	fed.AWS:   "eks.amazonaws.com/role-arn",
	fed.GCP:   "iam.gke.io/gcp-service-account",
	fed.Azure: "azure.workload.identity/client-id",
}

var clouds = []fed.Cloud{fed.AWS, fed.GCP, fed.Azure}

var cloudName = map[fed.Cloud]string{fed.AWS: "AWS", fed.GCP: "GCP", fed.Azure: "Azure"}

type obj = map[string]any

// Result is the generated policies plus notes on what could not be covered.
type Result struct {
	Policies []obj
	Warnings []string
}

// Kyverno generates ValidatingPolicies.
func Kyverno(s *snapshot.Snapshot, g *graph.Graph, findings []fed.Finding, opts Options) Result {
	if opts.Mode == "" {
		opts.Mode = "Audit"
	}
	if len(opts.Block) == 0 {
		opts.Block = []string{fed.FED001, fed.FED002}
	}
	var res Result
	pats := annotationPatterns(s, g)

	if p := blockOvertrusted(g, findings, pats, opts, &res.Warnings); p != nil {
		res.Policies = append(res.Policies, p)
	}

	want := map[string]bool{}
	for _, c := range opts.Clusters {
		want[c] = true
	}
	for _, c := range s.Clusters {
		if len(want) > 0 && !want[c.Name] {
			continue
		}
		if p := trustedAnnotations(c, g, pats, opts.Mode, &res.Warnings); p != nil {
			res.Policies = append(res.Policies, p)
		}
	}
	if len(s.SPIRE) > 0 {
		// The ClusterRole goes first: Kyverno checks its permissions once,
		// when the policy is created, and a policy created before the role
		// stays not-ready until it is recreated.
		res.Policies = append([]obj{spireReadRole()}, res.Policies...)
		res.Policies = append(res.Policies, spiffeIDPerServiceAccount(opts.Mode))
	}
	return res
}

// annotationPatterns maps each principal node to anchored RE2 patterns that
// match the annotation values referencing it. Exact IDs come from the collect
// manifest; without it AWS matches the role name in any account/path and
// Azure (client IDs) cannot be covered.
func annotationPatterns(s *snapshot.Snapshot, g *graph.Graph) map[string][]string {
	out := map[string][]string{}
	for id, node := range s.PrincipalIDs {
		out[node] = append(out[node], "^"+regexp.QuoteMeta(id)+"$")
	}
	for _, node := range g.NodesOfKind(graph.KindCloudPrincipal) {
		if len(out[node]) > 0 {
			continue
		}
		n := g.Nodes[node]
		name := strings.TrimPrefix(node, n.Cloud+":")
		switch fed.Cloud(n.Cloud) {
		case fed.AWS:
			out[node] = []string{`^arn:aws[a-z-]*:iam::[0-9]+:role/(.+/)?` + regexp.QuoteMeta(name) + "$"}
		case fed.GCP:
			if strings.Contains(name, "@") {
				out[node] = []string{"^" + regexp.QuoteMeta(name) + "$"}
			}
		}
	}
	for k := range out {
		sort.Strings(out[k])
	}
	return out
}

// ---- CEL helpers ----

// celString quotes s as a CEL raw string literal. RE2 patterns from
// regexp.QuoteMeta contain backslashes, which raw strings keep verbatim.
func celString(s string) string {
	if !strings.Contains(s, "'") {
		return "r'" + s + "'"
	}
	return `r"` + s + `"`
}

func celList(xs []string) string {
	q := make([]string, len(xs))
	for i, x := range xs {
		q[i] = celString(x)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

// annotationVar is a CEL variable holding a service account annotation or ”.
func annotationVar(cloud fed.Cloud) obj {
	return obj{
		"name":       string(cloud),
		"expression": fmt.Sprintf("object.metadata.?annotations[?'%s'].orValue('')", annotationKey[cloud]),
	}
}

func actions(mode string) []string {
	if mode == "Enforce" {
		return []string{"Deny"}
	}
	return []string{"Audit"}
}

var serviceAccounts = obj{"resourceRules": []obj{{
	"apiGroups":   []string{""},
	"apiVersions": []string{"v1"},
	"operations":  []string{"CREATE", "UPDATE"},
	"resources":   []string{"serviceaccounts"},
}}}

func metadata(name, title, severity, subject, description string) obj {
	return obj{
		"name":   name,
		"labels": obj{"app.kubernetes.io/managed-by": "federa"},
		"annotations": obj{
			"policies.kyverno.io/title":       title,
			"policies.kyverno.io/category":    "Workload Identity Federation",
			"policies.kyverno.io/severity":    severity,
			"policies.kyverno.io/subject":     subject,
			"policies.kyverno.io/description": description,
		},
	}
}

func validatingPolicy(meta obj, mode string, match obj, variables, validations []obj) obj {
	spec := obj{
		"validationActions": actions(mode),
		"evaluation":        obj{"background": obj{"enabled": true}},
		"matchConstraints":  match,
		"validations":       validations,
	}
	if len(variables) > 0 {
		spec["variables"] = variables
	}
	return obj{"apiVersion": APIVersion, "kind": "ValidatingPolicy", "metadata": meta, "spec": spec}
}

// policyName makes a valid Kubernetes object name.
func policyName(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	n := strings.Trim(b.String(), "-")
	if len(n) > 63 {
		n = strings.TrimRight(n[:63], "-")
	}
	return n
}

// ---- 1. block annotations to over-trusted principals ----

func blockOvertrusted(g *graph.Graph, findings []fed.Finding, pats map[string][]string, opts Options, warn *[]string) obj {
	reasons := map[string][]string{}
	for _, f := range findings {
		if !containsStr(opts.Block, f.ID) {
			continue
		}
		if _, ok := annotationKey[f.Cloud]; !ok {
			continue
		}
		node := snapshot.PrincipalID(f.Cloud, f.Principal)
		if _, ok := g.Nodes[node]; !ok {
			continue // e.g. GCP provider findings: not annotatable
		}
		r := f.ID
		if rule, ok := fed.RuleByID(f.ID); ok {
			r += " " + rule.Name
		}
		if !containsStr(reasons[node], r) {
			reasons[node] = append(reasons[node], r)
		}
	}
	nodes := make([]string, 0, len(reasons))
	for n := range reasons {
		nodes = append(nodes, n)
	}
	sort.Strings(nodes)

	used := map[fed.Cloud]bool{}
	var validations []obj
	for _, node := range nodes {
		n := g.Nodes[node]
		cloud := fed.Cloud(n.Cloud)
		p := pats[node]
		if len(p) == 0 {
			*warn = append(*warn, fmt.Sprintf("%s: no annotation value known (needs a 'federa collect' manifest); not covered by federa-block-overtrusted-principals", node))
			continue
		}
		used[cloud] = true
		name := strings.TrimPrefix(node, n.Cloud+":")
		sort.Strings(reasons[node])
		validations = append(validations, obj{
			"expression": fmt.Sprintf("!%s.exists(p, variables.%s.matches(p))", celList(p), cloud),
			"message": fmt.Sprintf("%s references %s principal %s, which federa flags as over-trusted (%s). Fix its trust policy before binding workloads to it.",
				annotationKey[cloud], cloudName[cloud], name, strings.Join(reasons[node], "; ")),
		})
	}
	if len(validations) == 0 {
		return nil
	}
	var variables []obj
	for _, c := range clouds {
		if used[c] {
			variables = append(variables, annotationVar(c))
		}
	}
	return validatingPolicy(
		metadata("federa-block-overtrusted-principals", "Block over-trusted cloud principals", "high", "ServiceAccount",
			"Generated by federa. Rejects ServiceAccounts whose workload identity annotation (IRSA, GKE Workload Identity, Azure Workload Identity) references a cloud principal whose federation trust is too broad ("+strings.Join(opts.Block, ", ")+"): other identities can become it too. Existing ServiceAccounts are reported by background scans."),
		opts.Mode, serviceAccounts, variables, validations)
}

// ---- 2. annotations must reference a principal that trusts the SA ----

// trustedPatterns returns, per cloud, the annotation patterns a service
// account may use: principals whose trust accepts it with the default
// audience (what the cloud's mutating webhook requests).
func trustedPatterns(g *graph.Graph, saID string, pats map[string][]string) map[fed.Cloud][]string {
	out := map[fed.Cloud][]string{}
	for _, e := range g.Out(saID) {
		if e.Kind != graph.EdgeCanAssume {
			continue
		}
		cloud := fed.Cloud(g.Nodes[e.To].Cloud)
		ok := false
		for _, a := range e.Audiences {
			if a == "default" || a == fed.DefaultAudience[cloud] {
				ok = true
			}
		}
		if !ok {
			continue
		}
		for _, p := range pats[e.To] {
			if !containsStr(out[cloud], p) {
				out[cloud] = append(out[cloud], p)
			}
		}
	}
	for c := range out {
		sort.Strings(out[c])
	}
	return out
}

func trustedAnnotations(c snapshot.Cluster, g *graph.Graph, pats map[string][]string, mode string, warn *[]string) obj {
	// allowed[cloud]["<ns>_<sa>"] = patterns. '_' cannot appear in namespace
	// or service account names, so the key is unambiguous.
	allowed := map[fed.Cloud]map[string][]string{}
	for _, sa := range c.ServiceAccounts {
		key := sa.Namespace + "_" + sa.Name
		for cloud, p := range trustedPatterns(g, snapshot.SAID(c.Name, sa.Namespace, sa.Name), pats) {
			if allowed[cloud] == nil {
				allowed[cloud] = map[string][]string{}
			}
			allowed[cloud][key] = p
		}
	}

	variables := []obj{{
		"name":       "key",
		"expression": "object.metadata.?namespace.orValue(request.namespace) + '_' + object.metadata.name",
	}}
	var validations []obj
	for _, cloud := range clouds {
		key := annotationKey[cloud]
		// A cloud with no principals in the snapshot was not collected:
		// an empty allow-list would reject every annotation for it.
		if !hasCloudPrincipals(g, cloud) {
			*warn = append(*warn, fmt.Sprintf("cluster %s: no %s principals in the snapshot; %s is not checked", c.Name, cloudName[cloud], key))
			continue
		}
		if cloud == fed.Azure && !hasCloudPatterns(pats, g, fed.Azure) {
			*warn = append(*warn, fmt.Sprintf("cluster %s: Azure client IDs unknown (needs a 'federa collect' manifest); %s is not checked", c.Name, key))
			continue
		}
		variables = append(variables, annotationVar(cloud), obj{
			"name":       "allowed_" + string(cloud),
			"expression": celMap(allowed[cloud]),
		})
		validations = append(validations, obj{
			"expression": fmt.Sprintf("variables.%[1]s == '' || variables.allowed_%[1]s[?variables.key].orValue([]).exists(p, variables.%[1]s.matches(p))", cloud),
			"message": fmt.Sprintf("%s references a principal whose %s trust does not accept this service account (cluster %s): the workload would fail to get credentials. Fix the principal's trust or the annotation, then regenerate this policy with federa.",
				key, cloudName[cloud], c.Name),
		})
	}
	if len(validations) == 0 {
		return nil
	}
	return validatingPolicy(
		metadata("federa-trusted-annotations-"+policyName(c.Name),
			"Workload identity annotations must reference a principal that trusts the service account", "medium", "ServiceAccount",
			fmt.Sprintf("Generated by federa for cluster %s. Each ServiceAccount may only reference cloud principals whose federation trust accepts it. Regenerate after changing cloud trusts; ServiceAccounts created after the snapshot are not in the allowlist yet.", c.Name)),
		mode, serviceAccounts, variables, validations)
}

// celMap renders map[string][]string as a CEL map literal with sorted keys.
func celMap(m map[string][]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("{")
	for i, k := range keys {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "'%s': %s", k, celList(m[k]))
	}
	b.WriteString("}")
	return b.String()
}

func hasCloudPrincipals(g *graph.Graph, cloud fed.Cloud) bool {
	for _, n := range g.Nodes {
		if n.Kind == graph.KindCloudPrincipal && fed.Cloud(n.Cloud) == cloud {
			return true
		}
	}
	return false
}

func hasCloudPatterns(pats map[string][]string, g *graph.Graph, cloud fed.Cloud) bool {
	for node, v := range pats {
		if n, ok := g.Nodes[node]; ok && fed.Cloud(n.Cloud) == cloud && len(v) > 0 {
			return true
		}
	}
	return false
}

// ---- 3. SPIRE: ClusterSPIFFEID must be per service account ----

func spiffeIDPerServiceAccount(mode string) obj {
	match := obj{"resourceRules": []obj{{
		"apiGroups":   []string{"spire.spiffe.io"},
		"apiVersions": []string{"v1alpha1"},
		"operations":  []string{"CREATE", "UPDATE"},
		"resources":   []string{"clusterspiffeids"},
	}}}
	return validatingPolicy(
		metadata("federa-spiffeid-per-serviceaccount", "ClusterSPIFFEID must not give one SPIFFE ID to a whole namespace", "high", "ClusterSPIFFEID",
			"Generated by federa (FED009). Rejects ClusterSPIFFEIDs whose spiffeIDTemplate does not include the pod's service account and that have no podSelector: every selected pod would share one SPIFFE ID, and with it every cloud principal that trusts that ID."),
		mode, match, nil, []obj{{
			"expression": "object.spec.spiffeIDTemplate.contains('ServiceAccountName') || " +
				"size(object.spec.?podSelector.?matchLabels.orValue({})) + size(object.spec.?podSelector.?matchExpressions.orValue([])) > 0",
			"message": "spiffeIDTemplate does not include .PodSpec.ServiceAccountName and spec.podSelector is empty: every selected pod would get the same SPIFFE ID. Add the service account to the template or narrow the podSelector.",
		}})
}

// spireReadRole lets Kyverno read ClusterSPIFFEIDs. Without it the SPIRE
// policy is never ready: Kyverno only watches resources it can list, and
// its default roles do not cover third-party CRDs. The labels aggregate the
// rules into Kyverno's own controller ClusterRoles.
func spireReadRole() obj {
	return obj{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "ClusterRole",
		"metadata": obj{
			"name": "federa:kyverno:clusterspiffeids",
			"labels": obj{
				"app.kubernetes.io/managed-by":                       "federa",
				"rbac.kyverno.io/aggregate-to-admission-controller":  "true",
				"rbac.kyverno.io/aggregate-to-background-controller": "true",
				"rbac.kyverno.io/aggregate-to-reports-controller":    "true",
			},
		},
		"rules": []obj{{
			"apiGroups": []string{"spire.spiffe.io"},
			"resources": []string{"clusterspiffeids"},
			"verbs":     []string{"get", "list", "watch"},
		}},
	}
}

func containsStr(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

// WriteYAML writes policies as a multi-document YAML stream.
func WriteYAML(w io.Writer, policies []obj) error {
	var buf bytes.Buffer
	buf.WriteString("# Generated by federa. Review before applying; regenerate after cloud trust changes.\n")
	for _, p := range policies {
		b, err := yaml.Marshal(p)
		if err != nil {
			return err
		}
		buf.WriteString("---\n")
		buf.Write(b)
	}
	_, err := w.Write(buf.Bytes())
	return err
}
