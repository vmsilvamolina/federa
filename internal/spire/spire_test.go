package spire

import "testing"

const entryShow = `{"entries":[
 {"id":"1","spiffe_id":{"trust_domain":"example.org","path":"/ns/payments/sa/api"},
  "parent_id":{"trust_domain":"example.org","path":"/spire/agent/k8s_psat/prod/n1"},
  "selectors":[{"type":"k8s","value":"ns:payments"},{"type":"k8s","value":"sa:api"}]},
 {"id":"2","spiffe_id":{"trust_domain":"example.org","path":"/ns/batch"},
  "parent_id":{"trust_domain":"example.org","path":"/spire/agent/k8s_psat/prod/n1"},
  "selectors":[{"type":"k8s","value":"ns:batch"}]},
 {"id":"3","spiffe_id":{"trust_domain":"example.org","path":"/web"},
  "parent_id":{"trust_domain":"example.org","path":"/spire/agent/k8s_psat/prod/n1"},
  "selectors":[{"type":"k8s","value":"ns:web"},{"type":"k8s","value":"pod-label:app:web"}]},
 {"id":"4","spiffe_id":{"trust_domain":"example.org","path":"/node"},
  "parent_id":{"trust_domain":"example.org","path":"/spire/server"},
  "selectors":[{"type":"k8s_psat","value":"cluster:prod"}]},
 {"id":"5","spiffe_id":{"trust_domain":"example.org","path":"/vm"},
  "parent_id":{"trust_domain":"example.org","path":"/spire/agent/x"},
  "selectors":[{"type":"unix","value":"uid:1000"}]}
]}`

func TestParseWrappedEntryShow(t *testing.T) {
	s, err := Parse([]byte(`{"name":"prod","issuer":"https://oidc.example.org","entries":` + entryShow + `}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Entries) != 5 || s.Entries[0].SPIFFEID.String() != "spiffe://example.org/ns/payments/sa/api" {
		t.Fatalf("entries: %+v", s.Entries)
	}
}

func TestScope(t *testing.T) {
	s, _ := Parse([]byte(`{"entries":` + entryShow + `}`))
	e := s.Entries

	if m, x := e[0].Scope().Matches("c", "payments", "api"); !m || !x {
		t.Error("exact ns+sa entry should match exactly")
	}
	if m, _ := e[0].Scope().Matches("c", "payments", "worker"); m {
		t.Error("other SA must not match")
	}
	if m, x := e[1].Scope().Matches("c", "batch", "anything"); !m || !x || !e[1].Scope().NamespaceWide() {
		t.Error("ns-only entry matches every SA in the namespace")
	}
	if m, x := e[2].Scope().Matches("c", "web", "default"); !m || x {
		t.Error("pod-label entry is a conditional match")
	}
	if !e[3].IsNodeEntry() {
		t.Error("parent /spire/server is a node entry")
	}
	if m, _ := e[4].Scope().Matches("c", "any", "any"); m {
		t.Error("unix entry is not a k8s workload")
	}
}
