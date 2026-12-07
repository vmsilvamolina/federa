// Package graph holds the identity federation graph model.
package graph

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
)

type Node struct {
	ID    string            `json:"id"`
	Kind  NodeKind          `json:"kind"`
	Cloud string            `json:"cloud,omitempty"`
	Attrs map[string]string `json:"attrs,omitempty"`
}

type Edge struct {
	From     string   `json:"from"`
	To       string   `json:"to"`
	Kind     EdgeKind `json:"kind"`
	Evidence string   `json:"evidence,omitempty"`
}

type Graph struct {
	Nodes map[string]Node `json:"nodes"`
	Edges []Edge          `json:"edges"`
}

func New() *Graph {
	return &Graph{Nodes: map[string]Node{}}
}

func (g *Graph) AddNode(n Node) {
	if _, ok := g.Nodes[n.ID]; !ok {
		g.Nodes[n.ID] = n
	}
}

func (g *Graph) AddEdge(e Edge) {
	g.Edges = append(g.Edges, e)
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
