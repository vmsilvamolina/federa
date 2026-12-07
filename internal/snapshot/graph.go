package snapshot

import (
	"sort"
	"strings"

	"github.com/vmsilvamolina/federa/internal/fed"
	"github.com/vmsilvamolina/federa/internal/graph"
)

// SAID is the graph node ID of a Kubernetes service account.
func SAID(cluster, ns, name string) string {
	return "k8s:" + cluster + "/" + ns + "/" + name
}

// PrincipalID is the graph node ID of a cloud principal.
func PrincipalID(c fed.Cloud, name string) string {
	return string(c) + ":" + name
}

var verdictRank = map[fed.Verdict]int{fed.Allowed: 0, fed.Conditional: 1, fed.Denied: 2}

// Graph computes can-assume edges from every collected service account to
// every cloud principal, testing each audience the workload could request.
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

	auds := s.Audiences()
	for _, c := range s.Clusters {
		for _, sa := range c.ServiceAccounts {
			from := SAID(c.Name, sa.Namespace, sa.Name)
			g.AddNode(graph.Node{ID: from, Kind: graph.KindServiceAccount, Attrs: map[string]string{
				"cluster": c.Name, "issuer": c.Issuer, "subject": sa.Subject(),
			}})

			best := map[string]*graph.Edge{}
			for _, aud := range auds {
				for _, a := range s.Evaluate(fed.Token{Issuer: c.Issuer, Sub: sa.Subject(), Aud: aud}) {
					if a.Verdict == fed.Denied {
						continue
					}
					to := PrincipalID(a.Cloud, a.Principal)
					audLabel := aud
					if audLabel == "" {
						audLabel = "default"
					}
					e, ok := best[to]
					if !ok {
						best[to] = &graph.Edge{From: from, To: to, Kind: graph.EdgeCanAssume,
							Verdict: string(a.Verdict), Via: a.Via, Note: a.Note, Audiences: []string{audLabel}}
						continue
					}
					if !contains(e.Audiences, audLabel) {
						e.Audiences = append(e.Audiences, audLabel)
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
	}
	return g
}

// ResolveSA finds a service account node by "cluster/ns/name", "ns/name" or
// a full subject. Returns every match (same SA name in several clusters).
func ResolveSA(g *graph.Graph, ref string) []string {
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
	if _, ok := g.Nodes[ref]; ok {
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
