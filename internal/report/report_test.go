package report

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/vmsilvamolina/federa/internal/fed"
	"github.com/vmsilvamolina/federa/internal/graph"
)

var findings = []fed.Finding{
	{ID: fed.FED001, Severity: fed.SevCritical, Cloud: fed.AWS, Principal: "r1", Issuer: "iss", Message: "m1"},
	{ID: fed.FED005, Severity: fed.SevMedium, Cloud: fed.AWS, Principal: "r2", Message: "m2",
		Resource: &fed.Resource{Cluster: "prod", Kind: "ServiceAccount", Namespace: "payments", Name: "worker"}},
}

func TestSARIF(t *testing.T) {
	var buf bytes.Buffer
	src := func(f fed.Finding) string {
		if f.Principal == "r1" {
			return "snap/aws/r1.json"
		}
		return ""
	}
	if err := SARIF(&buf, findings, src); err != nil {
		t.Fatal(err)
	}
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string         `json:"id"`
						Properties map[string]any `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				RuleIndex int    `json:"ruleIndex"`
				Level     string `json:"level"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string } `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	if log.Version != "2.1.0" || len(run.Tool.Driver.Rules) != len(fed.Rules) {
		t.Fatalf("bad header: %+v", log)
	}
	r0, r1 := run.Results[0], run.Results[1]
	if r0.Level != "error" || r1.Level != "warning" {
		t.Errorf("levels: %s %s", r0.Level, r1.Level)
	}
	if run.Tool.Driver.Rules[r1.RuleIndex].ID != r1.RuleID {
		t.Errorf("ruleIndex must point to the rule: %d", r1.RuleIndex)
	}
	if len(r0.Locations) != 1 || r0.Locations[0].PhysicalLocation.ArtifactLocation.URI != "snap/aws/r1.json" {
		t.Errorf("location: %+v", r0.Locations)
	}
	if len(r1.Locations) != 0 {
		t.Errorf("no source -> no location")
	}
	if r0.PartialFingerprints["federaFinding/v1"] == "" || r0.PartialFingerprints["federaFinding/v1"] == r1.PartialFingerprints["federaFinding/v1"] {
		t.Error("fingerprints must be set and distinct")
	}
	if run.Tool.Driver.Rules[0].Properties["security-severity"] != "9.5" {
		t.Error("critical rule must carry GitHub security-severity")
	}
}

func TestFingerprintStable(t *testing.T) {
	f := findings[0]
	g := f
	g.Message = "reworded"
	if Fingerprint(f) != Fingerprint(g) {
		t.Error("fingerprint must not depend on the message text")
	}
}

func TestPolicyReport(t *testing.T) {
	var buf bytes.Buffer
	now := time.Unix(1700000000, 0)
	if err := PolicyReport(&buf, findings, PolicyReportOptions{Now: now}); err != nil {
		t.Fatal(err)
	}
	var rep struct {
		APIVersion string             `json:"apiVersion"`
		Kind       string             `json:"kind"`
		Summary    struct{ Fail int } `json:"summary"`
		Results    []struct {
			Policy, Rule, Severity, Result string
			Resources                      []struct{ Kind, Namespace, Name string }
			Timestamp                      struct{ Seconds int64 }
		} `json:"results"`
	}
	if err := json.Unmarshal(buf.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.APIVersion != "wgpolicyk8s.io/v1alpha2" || rep.Kind != "ClusterPolicyReport" || rep.Summary.Fail != 2 {
		t.Fatalf("header: %+v", rep)
	}
	r := rep.Results[1]
	if r.Policy != "FED005" || r.Rule != "broken-annotation" || r.Result != "fail" || r.Severity != "medium" {
		t.Errorf("result: %+v", r)
	}
	if len(r.Resources) != 1 || r.Resources[0].Name != "worker" || r.Resources[0].Namespace != "payments" {
		t.Errorf("resource: %+v", r.Resources)
	}
	if r.Timestamp.Seconds != 1700000000 {
		t.Errorf("timestamp: %d", r.Timestamp.Seconds)
	}
	if len(rep.Results[0].Resources) != 0 {
		t.Error("cloud-only finding has no k8s resource")
	}
}

// Policy Reporter drops results that share resource, policy, rule and
// message unless properties.resultID tells them apart.
func TestPolicyReportResultIDs(t *testing.T) {
	same := []fed.Finding{
		{ID: fed.FED006, Severity: fed.SevHigh, Cloud: fed.AWS, Principal: "a", Message: "reachable from 55 service accounts"},
		{ID: fed.FED006, Severity: fed.SevHigh, Cloud: fed.Azure, Principal: "b", Message: "reachable from 55 service accounts"},
	}
	var buf bytes.Buffer
	if err := PolicyReport(&buf, same, PolicyReportOptions{}); err != nil {
		t.Fatal(err)
	}
	var rep struct {
		Results []struct {
			Message    string
			Properties map[string]string
		}
	}
	if err := json.Unmarshal(buf.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	a, b := rep.Results[0], rep.Results[1]
	if a.Properties["resultID"] == "" || a.Properties["resultID"] == b.Properties["resultID"] {
		t.Errorf("resultIDs must be set and distinct: %q %q", a.Properties["resultID"], b.Properties["resultID"])
	}
	if a.Message != "aws:a: reachable from 55 service accounts" {
		t.Errorf("message: %q", a.Message)
	}
}

func sampleGraph() *graph.Graph {
	g := graph.New()
	g.AddNode(graph.Node{ID: "k8s:eks-prod/payments/api", Kind: graph.KindServiceAccount, Attrs: map[string]string{"cluster": "eks-prod", "namespace": "payments"}})
	g.AddNode(graph.Node{ID: "spiffe://td/ns/x", Kind: graph.KindSPIFFEID})
	g.AddNode(graph.Node{ID: "aws:role\"q", Kind: graph.KindCloudPrincipal, Cloud: "aws"})
	g.AddNode(graph.Node{ID: "gcp:sa@p.iam", Kind: graph.KindCloudPrincipal, Cloud: "gcp"})
	g.AddNode(graph.Node{ID: "k8s:eks-prod/default/lonely", Kind: graph.KindServiceAccount, Attrs: map[string]string{"cluster": "eks-prod", "namespace": "default"}})
	g.AddEdge(graph.Edge{From: "k8s:eks-prod/payments/api", To: "aws:role\"q", Kind: graph.EdgeCanAssume, Verdict: "ALLOWED", Audiences: []string{"default"}})
	g.AddEdge(graph.Edge{From: "k8s:eks-prod/payments/api", To: "spiffe://td/ns/x", Kind: graph.EdgeAttestsAs, Verdict: "CONDITIONAL"})
	g.AddEdge(graph.Edge{From: "spiffe://td/ns/x", To: "gcp:sa@p.iam", Kind: graph.EdgeCanAssume, Verdict: "ALLOWED", Audiences: []string{"sts.amazonaws.com"}})
	return g
}

func TestMermaid(t *testing.T) {
	var buf bytes.Buffer
	if err := Mermaid(&buf, sampleGraph(), GraphOptions{Risky: map[string]bool{"gcp:sa@p.iam": true}}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"flowchart LR",
		`subgraph k8s_eks_prod["cluster eks-prod"]`,
		`["role#quot;q"]`,            // quotes escaped
		`-.->|"SPIRE"|`,              // conditional = dotted
		`-->|"AWS token"|`,           // AWS audience accepted by GCP = cross-cloud replay
		"linkStyle 2 stroke:#c0392b", // ...drawn in red
		"class ",                     // risky class applied
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "lonely") {
		t.Error("isolated nodes must be left out")
	}
}

func TestDOT(t *testing.T) {
	var buf bytes.Buffer
	if err := DOT(&buf, sampleGraph(), GraphOptions{Risky: map[string]bool{"gcp:sa@p.iam": true}}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "subgraph cluster_k8s_eks_prod {") || !strings.Contains(out, `label="role\"q"`) ||
		!strings.Contains(out, "style=dashed") || !strings.Contains(out, "fillcolor") {
		t.Errorf("DOT output:\n%s", out)
	}
	// every subgraph identifier must be a valid DOT ID
	for _, m := range regexp.MustCompile(`subgraph (\S+) \{`).FindAllStringSubmatch(out, -1) {
		if !regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`).MatchString(m[1]) {
			t.Errorf("invalid DOT identifier %q", m[1])
		}
	}
}
