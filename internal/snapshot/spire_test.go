package snapshot

import (
	"testing"

	"github.com/vmsilvamolina/federa/internal/fed"
	"github.com/vmsilvamolina/federa/internal/spire"
)

const spireIss = "oidc.spire.example.org"

func spireEntry(id, path string, sels ...string) spire.Entry {
	e := spire.Entry{ID: id,
		SPIFFEID: spire.ID{TrustDomain: "example.org", Path: path},
		ParentID: spire.ID{TrustDomain: "example.org", Path: "/spire/agent/k8s_psat/mesh/n1"}}
	for _, s := range sels {
		e.Selectors = append(e.Selectors, spire.Selector{Type: "k8s", Value: s})
	}
	return e
}

func spireFixture(t *testing.T) *Snapshot {
	return &Snapshot{
		Clusters: []Cluster{{Name: "mesh", Issuer: "https://oidc.eks.us-east-1.amazonaws.com/id/MESH", ServiceAccounts: []ServiceAccount{
			sa("payments", "api", ""), sa("payments", "worker", ""), sa("batch", "a", ""), sa("batch", "b", ""), sa("web", "default", ""),
		}}},
		SPIRE: []spire.Server{{Name: "mesh", Issuer: "https://" + spireIss, Clusters: []string{"mesh"}, Entries: []spire.Entry{
			spireEntry("e1", "/ns/payments/sa/api", "ns:payments", "sa:api"),
			spireEntry("e2", "/ns/batch", "ns:batch"),
			spireEntry("e3", "/web", "ns:web", "pod-label:app:web"),
		}}},
		AWS: []AWSRole{
			role(t, "spiffe-s3", spireIss, "StringEquals", "spiffe://example.org/ns/payments/sa/api"),
			role(t, "spiffe-batch", spireIss, "StringEquals", "spiffe://example.org/ns/batch"),
			role(t, "spiffe-web", spireIss, "StringEquals", "spiffe://example.org/web"),
		},
		PrincipalIDs: map[string]string{},
	}
}

func TestCanBecomeThroughSPIFFE(t *testing.T) {
	g := spireFixture(t).Graph()

	rs := CanBecome(g, SAID("mesh", "payments", "api"))
	if len(rs) != 1 || rs[0].Node != "aws:spiffe-s3" || rs[0].Through != "spiffe://example.org/ns/payments/sa/api" || rs[0].Verdict != string(fed.Allowed) {
		t.Errorf("payments/api via SPIFFE: %+v", rs)
	}
	if rs := CanBecome(g, SAID("mesh", "payments", "worker")); len(rs) != 0 {
		t.Errorf("worker has no entry: %+v", rs)
	}
	// pod-label selector -> conditional path
	rs = CanBecome(g, SAID("mesh", "web", "default"))
	if len(rs) != 1 || rs[0].Verdict != string(fed.Conditional) {
		t.Errorf("web via pod-label entry should be conditional: %+v", rs)
	}
	// starting from the SPIFFE ID itself
	if rs := CanBecome(g, "spiffe://example.org/ns/batch"); len(rs) != 1 || rs[0].Node != "aws:spiffe-batch" {
		t.Errorf("from SPIFFE ID: %+v", rs)
	}
}

func TestWhoCanThroughSPIFFE(t *testing.T) {
	g := spireFixture(t).Graph()
	got := map[string]string{}
	for _, r := range WhoCan(g, "aws:spiffe-batch") {
		got[r.Node] = r.Through
	}
	want := map[string]string{
		"spiffe://example.org/ns/batch": "",
		"k8s:mesh/batch/a":              "spiffe://example.org/ns/batch",
		"k8s:mesh/batch/b":              "spiffe://example.org/ns/batch",
	}
	for n, through := range want {
		if th, ok := got[n]; !ok || th != through {
			t.Errorf("who-can spiffe-batch: missing %s (through %s): %v", n, through, got)
		}
	}
}

func TestSPIREFindings(t *testing.T) {
	s := spireFixture(t)
	got := byID(s.GraphFindings(s.Graph(), GraphOptions{BlastRadius: 5}))
	if f := got[fed.FED009]; len(f) != 1 || f[0].Principal != "spiffe://example.org/ns/batch" {
		t.Errorf("FED009 for namespace-wide batch entry: %+v", f)
	}
	for _, f := range got[fed.FED008] {
		if f.Issuer == spireIss {
			t.Errorf("SPIRE issuer is known, no FED008: %+v", f)
		}
	}
	// batch/a and batch/b reach spiffe-batch: 2 SAs, 1 namespace -> under limit, no FED006.
	for _, f := range got[fed.FED006] {
		if f.Principal == "spiffe-batch" {
			t.Errorf("unexpected FED006: %+v", f)
		}
	}
	got = byID(s.GraphFindings(s.Graph(), GraphOptions{BlastRadius: 1}))
	found := false
	for _, f := range got[fed.FED006] {
		found = found || f.Principal == "spiffe-batch"
	}
	if !found {
		t.Error("with limit 1, two SAs behind one SPIFFE ID must trigger FED006")
	}
}

// Pod-bound entries (spire-controller-manager): one SPIFFE ID on pods of
// several service accounts is FED009; one per SA is not.
func TestSharedPodIDs(t *testing.T) {
	s := spireFixture(t)
	s.SPIRE[0].Entries = []spire.Entry{
		spireEntry("p1", "/ns/payments/sa/api", "pod-uid:u1"),
		spireEntry("p2", "/ns/batch", "pod-uid:u2"),
		spireEntry("p3", "/ns/batch", "pod-uid:u3"),
	}
	s.SPIRE[0].Pods = map[string]spire.Pod{
		"u1": {Cluster: "mesh", Namespace: "payments", ServiceAccount: "api"},
		"u2": {Cluster: "mesh", Namespace: "batch", ServiceAccount: "a"},
		"u3": {Cluster: "mesh", Namespace: "batch", ServiceAccount: "b"},
	}
	g := s.Graph()
	if rs := CanBecome(g, SAID("mesh", "payments", "worker")); len(rs) != 0 {
		t.Errorf("worker has no pod entry: %+v", rs)
	}
	if rs := CanBecome(g, SAID("mesh", "payments", "api")); len(rs) != 1 || rs[0].Verdict != string(fed.Allowed) {
		t.Errorf("api through its pod entry: %+v", rs)
	}
	var f9 []fed.Finding
	for _, f := range s.GraphFindings(g, GraphOptions{}) {
		if f.ID == fed.FED009 {
			f9 = append(f9, f)
		}
	}
	if len(f9) != 1 || f9[0].Principal != "spiffe://example.org/ns/batch" {
		t.Errorf("FED009: %+v", f9)
	}
}
