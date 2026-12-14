package snapshot

import (
	"sort"
	"strings"

	"github.com/vmsilvamolina/federa/internal/fed"
	"github.com/vmsilvamolina/federa/internal/graph"
	"github.com/vmsilvamolina/federa/internal/spire"
)

// SAID is the graph node ID of a Kubernetes service account.
func SAID(cluster, ns, name string) string {
	return "k8s:" + cluster + "/" + ns + "/" + name
}

// PrincipalID is the graph node ID of a cloud principal.
func PrincipalID(c fed.Cloud, name string) string {
	return string(c) + ":" + name
}

// SPIFFE ID nodes use the SPIFFE ID itself (spiffe://...) as node ID.

var verdictRank = map[fed.Verdict]int{fed.Allowed: 0, fed.Conditional: 1, fed.Denied: 2}

// Graph builds the identity graph:
//
//	ServiceAccount --can-assume--> CloudPrincipal   (cluster issuer, sub=system:serviceaccount:..)
//	ServiceAccount --attests-as--> SPIFFEID         (SPIRE registration entry selectors)
//	SPIFFEID       --can-assume--> CloudPrincipal   (SPIRE OIDC issuer, sub=spiffe://..)
//
// can-assume edges test every audience some trust accepts.
func (s *Snapshot) Graph() *graph.Graph {
	g := graph.New()
	for _, r := range s.AWS {
		g.AddNode(graph.Node{ID: PrincipalID(fed.AWS, r.Name), Kind: graph.KindCloudPrincipal, Cloud: string(fed.AWS)})
	}
	for _, sa := range s.GCP {
		g.AddNode(graph.Node{ID: PrincipalID(fed.GCP, sa.Name), Kind: graph.KindCloudPrincipal, Cloud: string(fed.GCP)})
	}
	for _, id := range s.Azure {
		g.AddNode(graph.Node{ID: PrincipalID(fed.Azure, id.Name), Kind: graph.KindCloudPrincipal, Cloud: string(fed.Azure)})
	}
	annotateImpact(g, s.Impacts())

	auds := s.Audiences()
	ev := s.evaluator()
	for _, c := range s.Clusters {
		for _, sa := range c.ServiceAccounts {
			from := SAID(c.Name, sa.Namespace, sa.Name)
			g.AddNode(graph.Node{ID: from, Kind: graph.KindServiceAccount, Attrs: map[string]string{
				"cluster": c.Name, "namespace": sa.Namespace, "issuer": c.Issuer, "subject": sa.Subject(),
			}})
			ev.addAssumeEdges(g, from, c.Issuer, sa.Subject(), auds)
		}
	}

	// Service accounts by cluster and namespace, so an entry scoped to a
	// namespace (or one pod) is only checked against that namespace.
	byNS := map[string]map[string][]ServiceAccount{}
	for _, c := range s.Clusters {
		m := map[string][]ServiceAccount{}
		for _, sa := range c.ServiceAccounts {
			m[sa.Namespace] = append(m[sa.Namespace], sa)
		}
		byNS[c.Name] = m
	}
	candidates := func(cluster string, sc spire.K8sScope) []ServiceAccount {
		if sc.Namespace != "" {
			return byNS[cluster][sc.Namespace]
		}
		var all []ServiceAccount
		for _, c := range s.Clusters {
			if c.Name == cluster {
				all = c.ServiceAccounts
			}
		}
		return all
	}

	for _, srv := range s.SPIRE {
		attested := map[string]bool{}
		for _, cl := range srv.Clusters {
			attested[cl] = true
		}
		for _, e := range srv.Entries {
			id := e.SPIFFEID.String()
			if id == "" || e.IsNodeEntry() {
				continue
			}
			if _, seen := g.Nodes[id]; !seen {
				g.AddNode(graph.Node{ID: id, Kind: graph.KindSPIFFEID, Attrs: map[string]string{
					"server": srv.Name, "issuer": srv.Issuer,
				}})
				if srv.Issuer != "" {
					ev.addAssumeEdges(g, id, srv.Issuer, id, auds)
				}
			}

			scope := srv.ScopeOf(e)
			if !scope.IsK8s {
				continue
			}
			for _, c := range s.Clusters {
				if !attested[c.Name] || scope.Cluster != "" && scope.Cluster != c.Name {
					continue
				}
				for _, sa := range candidates(c.Name, scope) {
					match, exact := scope.Matches(c.Name, sa.Namespace, sa.Name)
					if !match {
						continue
					}
					edge := graph.Edge{From: SAID(c.Name, sa.Namespace, sa.Name), To: id, Kind: graph.EdgeAttestsAs,
						Verdict: string(fed.Allowed), Via: "SPIRE " + srv.Name + " entry " + e.ID}
					if !exact {
						edge.Verdict = string(fed.Conditional)
						edge.Note = "also requires selectors: " + strings.Join(scope.Extra, ", ")
					}
					g.AddEdge(edge)
				}
			}
		}
	}
	return g
}

// addAssumeEdges evaluates a token (issuer, sub) for every audience and adds
// one can-assume edge per reachable principal, keeping the best verdict.
func (ev *evaluator) addAssumeEdges(g *graph.Graph, from, issuer, sub string, auds []string) {
	best := map[string]*graph.Edge{}
	for _, aud := range auds {
		for _, a := range ev.evaluate(fed.Token{Issuer: issuer, Sub: sub, Aud: aud}) {
			if a.Verdict == fed.Denied {
				continue
			}
			to := PrincipalID(a.Cloud, a.Principal)
			label := aud
			if label == "" {
				label = "default"
			}
			e, ok := best[to]
			if !ok {
				best[to] = &graph.Edge{From: from, To: to, Kind: graph.EdgeCanAssume,
					Verdict: string(a.Verdict), Via: a.Via, Note: a.Note, Audiences: []string{label}}
				continue
			}
			if !contains(e.Audiences, label) {
				e.Audiences = append(e.Audiences, label)
			}
			if verdictRank[a.Verdict] < verdictRank[fed.Verdict(e.Verdict)] {
				e.Verdict, e.Via, e.Note = string(a.Verdict), a.Via, a.Note
			}
		}
	}
	keys := make([]string, 0, len(best))
	for k := range best {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		g.AddEdge(*best[k])
	}
}

// Reach is one answer of CanBecome / WhoCan: an endpoint node, possibly
// reached through a SPIFFE ID.
type Reach struct {
	Node      string   `json:"node"`
	Verdict   string   `json:"verdict"`
	Through   string   `json:"through,omitempty"` // intermediate SPIFFE ID
	Audiences []string `json:"audiences,omitempty"`
	Via       string   `json:"via,omitempty"`
	Note      string   `json:"note,omitempty"`
	// Impact and Permissions describe what the endpoint, when it is a cloud
	// principal with collected permissions, is allowed to do.
	Impact      string `json:"impact,omitempty"`
	Permissions string `json:"permissions,omitempty"`
}

// chain combines two hops: the path is only as strong as its weakest edge.
func chain(first, second graph.Edge, endpoint string) Reach {
	v := first.Verdict
	if verdictRank[fed.Verdict(second.Verdict)] > verdictRank[fed.Verdict(v)] {
		v = second.Verdict
	}
	assume := second
	if first.Kind == graph.EdgeCanAssume {
		assume = first
	}
	var notes []string
	for _, n := range []string{first.Note, second.Note} {
		if n != "" {
			notes = append(notes, n)
		}
	}
	return Reach{Node: endpoint, Verdict: v, Through: first.To, Audiences: assume.Audiences,
		Via: assume.Via, Note: strings.Join(notes, "; ")}
}

func direct(e graph.Edge, endpoint string) Reach {
	return Reach{Node: endpoint, Verdict: e.Verdict, Audiences: e.Audiences, Via: e.Via, Note: e.Note}
}

// CanBecome lists the cloud principals reachable from a service account or
// SPIFFE ID node, directly or through a SPIFFE ID.
func CanBecome(g *graph.Graph, from string) []Reach {
	var out []Reach
	for _, e := range g.Out(from) {
		switch e.Kind {
		case graph.EdgeCanAssume:
			out = append(out, direct(e, e.To))
		case graph.EdgeAttestsAs:
			for _, e2 := range g.Out(e.To) {
				if e2.Kind == graph.EdgeCanAssume {
					out = append(out, chain(e, e2, e2.To))
				}
			}
		}
	}
	for i := range out {
		attrs := g.Nodes[out[i].Node].Attrs
		out[i].Impact, out[i].Permissions = attrs["impact"], attrs["permissions"]
	}
	sortReach(out)
	return out
}

// WhoCan lists the service accounts and SPIFFE IDs that can become a principal.
// Service accounts behind a SPIFFE ID are listed with Through set.
func WhoCan(g *graph.Graph, principal string) []Reach {
	var out []Reach
	for _, e := range g.In(principal) {
		out = append(out, direct(e, e.From))
		if g.Nodes[e.From].Kind == graph.KindSPIFFEID {
			for _, e0 := range g.In(e.From) {
				if e0.Kind != graph.EdgeAttestsAs {
					continue
				}
				r := chain(e0, e, e0.From)
				out = append(out, r)
			}
		}
	}
	sortReach(out)
	return out
}

func sortReach(rs []Reach) {
	sort.SliceStable(rs, func(i, j int) bool {
		vi, vj := verdictRank[fed.Verdict(rs[i].Verdict)], verdictRank[fed.Verdict(rs[j].Verdict)]
		if vi != vj {
			return vi < vj
		}
		if rs[i].Node != rs[j].Node {
			return rs[i].Node < rs[j].Node
		}
		return rs[i].Through < rs[j].Through
	})
}

// ResolveSA finds a service account node by "cluster/ns/name", "ns/name" or
// a full subject. A spiffe:// ID resolves to its SPIFFE node.
// Returns every match (same SA name in several clusters).
func ResolveSA(g *graph.Graph, ref string) []string {
	if strings.HasPrefix(ref, "spiffe://") {
		if _, ok := g.Nodes[ref]; ok {
			return []string{ref}
		}
		return nil
	}
	ref = strings.TrimPrefix(ref, "k8s:")
	if ns, name, ok := fed.KSA(ref); ok {
		ref = ns + "/" + name
	}
	var out []string
	for _, id := range g.NodesOfKind(graph.KindServiceAccount) {
		bare := strings.TrimPrefix(id, "k8s:")
		if bare == ref || strings.HasSuffix(bare, "/"+ref) {
			out = append(out, id)
		}
	}
	return out
}

// ResolvePrincipal finds principal nodes by "cloud:name" or bare name.
func ResolvePrincipal(g *graph.Graph, ref string) []string {
	if n, ok := g.Nodes[ref]; ok && n.Kind == graph.KindCloudPrincipal {
		return []string{ref}
	}
	var out []string
	for _, id := range g.NodesOfKind(graph.KindCloudPrincipal) {
		if strings.HasSuffix(id, ":"+ref) {
			out = append(out, id)
		}
	}
	return out
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

// Subgraph keeps only the edges on paths starting at (forward) or ending at
// (reverse) the seed nodes, following one SPIFFE hop. With no seeds it
// returns the graph minus nodes without edges.
func Subgraph(g *graph.Graph, seeds []string, forward bool) *graph.Graph {
	out := graph.New()
	seen := map[string]bool{}
	addEdge := func(e graph.Edge) {
		key := e.From + "|" + e.To + "|" + string(e.Kind)
		if seen[key] {
			return
		}
		seen[key] = true
		out.AddNode(g.Nodes[e.From])
		out.AddNode(g.Nodes[e.To])
		out.AddEdge(e)
	}
	if len(seeds) == 0 {
		for _, e := range g.Edges {
			addEdge(e)
		}
		return out
	}
	for _, seed := range seeds {
		if n, ok := g.Nodes[seed]; ok {
			out.AddNode(n)
		}
		if forward {
			for _, e := range g.Out(seed) {
				addEdge(e)
				if e.Kind == graph.EdgeAttestsAs {
					for _, e2 := range g.Out(e.To) {
						addEdge(e2)
					}
				}
			}
		} else {
			for _, e := range g.In(seed) {
				addEdge(e)
				if g.Nodes[e.From].Kind == graph.KindSPIFFEID {
					for _, e0 := range g.In(e.From) {
						addEdge(e0)
					}
				}
			}
		}
	}
	return out
}
