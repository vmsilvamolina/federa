// Package graph holds the identity federation graph model.
package graph

import "sort"

// NodeKind identifies the type of a node in the identity graph.
type NodeKind string

const (
	KindServiceAccount NodeKind = "ServiceAccount"
	KindSPIFFEID       NodeKind = "SPIFFEID"
	KindIssuer         NodeKind = "Issuer"
	KindCloudPrincipal NodeKind = "CloudPrincipal"
)

// EdgeKind identifies the relationship between two nodes.
type EdgeKind string

const (
	EdgeIssuedBy  EdgeKind = "issued-by"
	EdgeCanAssume EdgeKind = "can-assume"
	EdgeCanChain  EdgeKind = "can-chain"
	EdgeAttestsAs EdgeKind = "attests-as"
)

type Node struct {
	ID    string            `json:"id"`
	Kind  NodeKind          `json:"kind"`
	Cloud string            `json:"cloud,omitempty"`
	Attrs map[string]string `json:"attrs,omitempty"`
}

type Edge struct {
	From      string   `json:"from"`
	To        string   `json:"to"`
	Kind      EdgeKind `json:"kind"`
	Verdict   string   `json:"verdict,omitempty"`
	Via       string   `json:"via,omitempty"`
	Audiences []string `json:"audiences,omitempty"`
	Note      string   `json:"note,omitempty"`
}

// Graph is append-only: add edges with AddEdge so Out and In stay indexed.
type Graph struct {
	Nodes map[string]Node `json:"nodes"`
	Edges []Edge          `json:"edges"`

	out, in map[string][]int // edge indexes by From / To
}

func New() *Graph {
	return &Graph{Nodes: map[string]Node{}, out: map[string][]int{}, in: map[string][]int{}}
}

func (g *Graph) AddNode(n Node) {
	if _, ok := g.Nodes[n.ID]; !ok {
		g.Nodes[n.ID] = n
	}
}

func (g *Graph) AddEdge(e Edge) {
	g.index()
	g.out[e.From] = append(g.out[e.From], len(g.Edges))
	g.in[e.To] = append(g.in[e.To], len(g.Edges))
	g.Edges = append(g.Edges, e)
}

// index builds the adjacency maps for a graph not made by New (a literal
// or one decoded from JSON).
func (g *Graph) index() {
	if g.out != nil {
		return
	}
	g.out, g.in = map[string][]int{}, map[string][]int{}
	for i, e := range g.Edges {
		g.out[e.From] = append(g.out[e.From], i)
		g.in[e.To] = append(g.in[e.To], i)
	}
}

func (g *Graph) pick(idx []int) []Edge {
	if len(idx) == 0 {
		return nil
	}
	out := make([]Edge, len(idx))
	for i, j := range idx {
		out[i] = g.Edges[j]
	}
	return out
}

// Out returns edges leaving id, in insertion order.
func (g *Graph) Out(id string) []Edge {
	g.index()
	return g.pick(g.out[id])
}

// In returns edges entering id, in insertion order.
func (g *Graph) In(id string) []Edge {
	g.index()
	return g.pick(g.in[id])
}

// NodesOfKind returns node IDs of a kind, sorted.
func (g *Graph) NodesOfKind(k NodeKind) []string {
	var ids []string
	for id, n := range g.Nodes {
		if n.Kind == k {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

// Reachable returns every node reachable from start following edges forward.
func (g *Graph) Reachable(start string) []Node {
	adj := map[string][]string{}
	for _, e := range g.Edges {
		adj[e.From] = append(adj[e.From], e.To)
	}
	seen := map[string]bool{start: true}
	queue := []string{start}
	var out []Node
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, next := range adj[cur] {
			if seen[next] {
				continue
			}
			seen[next] = true
			if n, ok := g.Nodes[next]; ok {
				out = append(out, n)
			}
			queue = append(queue, next)
		}
	}
	return out
}
