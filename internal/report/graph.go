package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/vmsilvamolina/federa/internal/fed"
	"github.com/vmsilvamolina/federa/internal/graph"
)

// GraphOptions controls graph rendering.
type GraphOptions struct {
	// Risky marks nodes (principals, SPIFFE IDs) that have high or critical findings.
	Risky map[string]bool
}

type group struct {
	id, label string
	nodes     []string
}

// groups buckets the nodes that take part in an edge: one group per cluster,
// one for SPIFFE IDs, one per cloud. Isolated nodes are left out.
func groups(g *graph.Graph) []group {
	used := map[string]bool{}
	for _, e := range g.Edges {
		used[e.From], used[e.To] = true, true
	}
	byKey := map[string]*group{}
	for id := range used {
		n, ok := g.Nodes[id]
		if !ok {
			continue
		}
		var key, label string
		switch n.Kind {
		case graph.KindServiceAccount:
			key, label = "k8s_"+n.Attrs["cluster"], "cluster "+n.Attrs["cluster"]
		case graph.KindSPIFFEID:
			key, label = "spiffe", "SPIFFE"
		case graph.KindCloudPrincipal:
			key, label = n.Cloud, cloudName(fed.Cloud(n.Cloud))
		default:
			key, label = "other", "other"
		}
		gr, ok := byKey[key]
		if !ok {
			gr = &group{id: identifier(key), label: label}
			byKey[key] = gr
		}
		gr.nodes = append(gr.nodes, id)
	}
	// Order: clusters, SPIFFE, clouds.
	rank := func(k string) int {
		switch {
		case strings.HasPrefix(k, "k8s_"):
			return 0
		case k == "spiffe":
			return 1
		}
		return 2
	}
	var out []group
	for _, gr := range byKey {
		sort.Strings(gr.nodes)
		out = append(out, *gr)
	}
	sort.Slice(out, func(i, j int) bool {
		if rank(out[i].id) != rank(out[j].id) {
			return rank(out[i].id) < rank(out[j].id)
		}
		return out[i].id < out[j].id
	})
	return out
}

// identifier makes a string safe as a Mermaid / DOT identifier.
func identifier(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	return b.String()
}

// nodeLabel is the short label shown in the diagram.
func nodeLabel(g *graph.Graph, id string) string {
	n := g.Nodes[id]
	switch n.Kind {
	case graph.KindServiceAccount:
		return n.Attrs["namespace"] + "/" + id[strings.LastIndex(id, "/")+1:]
	case graph.KindCloudPrincipal:
		return strings.TrimPrefix(id, n.Cloud+":")
	}
	return id
}

// impactOf is the impact tier recorded on a principal node, or "".
func impactOf(g *graph.Graph, id string) string {
	return g.Nodes[id].Attrs["impact"]
}

func cloudName(c fed.Cloud) string {
	switch c {
	case fed.AWS:
		return "AWS"
	case fed.GCP:
		return "GCP"
	case fed.Azure:
		return "Azure"
	}
	return string(c)
}

// edgeStyle describes how an edge is drawn.
type edgeStyle struct {
	label      string
	crossCloud bool // token minted for another cloud is accepted (FED007 in action)
}

// styleOf labels SPIRE links and edges that only work with a non-default
// audience. When that audience belongs to another cloud the edge is a
// cross-cloud token replay and is labelled "<Cloud> token".
func styleOf(g *graph.Graph, e graph.Edge) edgeStyle {
	if e.Kind == graph.EdgeAttestsAs {
		return edgeStyle{label: "SPIRE"}
	}
	var other []string
	for _, a := range e.Audiences {
		if a == "default" {
			return edgeStyle{} // works with the cloud default: nothing surprising to show
		}
		other = append(other, a)
	}
	target := fed.Cloud(g.Nodes[e.To].Cloud)
	var owners, custom []string
	for _, a := range other {
		if owner, ok := fed.ForeignAudience(target, a); ok {
			if name := cloudName(owner) + " token"; !containsStr(owners, name) {
				owners = append(owners, name)
			}
		} else {
			custom = append(custom, a)
		}
	}
	if len(owners) > 0 {
		return edgeStyle{label: strings.Join(owners, ", "), crossCloud: true}
	}
	return edgeStyle{label: "aud " + strings.Join(custom, ", ")}
}

func containsStr(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

func ids(g *graph.Graph) map[string]string {
	all := make([]string, 0, len(g.Nodes))
	for id := range g.Nodes {
		all = append(all, id)
	}
	sort.Strings(all)
	m := map[string]string{}
	for i, id := range all {
		m[id] = fmt.Sprintf("n%d", i+1)
	}
	return m
}

func sortedEdges(g *graph.Graph) []graph.Edge {
	es := append([]graph.Edge{}, g.Edges...)
	sort.SliceStable(es, func(i, j int) bool {
		if es[i].From != es[j].From {
			return es[i].From < es[j].From
		}
		return es[i].To < es[j].To
	})
	return es
}

func mermaidText(s string) string {
	return strings.NewReplacer(`"`, "#quot;", "|", "#124;").Replace(s)
}

// Mermaid writes the graph as a Mermaid flowchart. ALLOWED edges are solid,
// CONDITIONAL edges dotted; risky nodes are highlighted.
func Mermaid(w io.Writer, g *graph.Graph, opts GraphOptions) error {
	id := ids(g)
	var b strings.Builder
	b.WriteString("flowchart LR\n")
	for _, gr := range groups(g) {
		fmt.Fprintf(&b, "  subgraph %s[\"%s\"]\n", gr.id, mermaidText(gr.label))
		for _, n := range gr.nodes {
			label := mermaidText(nodeLabel(g, n))
			if imp := impactOf(g, n); imp != "" {
				label += "<br/><small>" + imp + "</small>"
			}
			fmt.Fprintf(&b, "    %s[\"%s\"]\n", id[n], label)
		}
		b.WriteString("  end\n")
	}
	var cross []string
	for i, e := range sortedEdges(g) {
		arrow := "-->"
		if e.Verdict == string(fed.Conditional) {
			arrow = "-.->"
		}
		st := styleOf(g, e)
		if st.crossCloud {
			cross = append(cross, fmt.Sprint(i))
		}
		if st.label != "" {
			fmt.Fprintf(&b, "  %s %s|\"%s\"| %s\n", id[e.From], arrow, mermaidText(st.label), id[e.To])
		} else {
			fmt.Fprintf(&b, "  %s %s %s\n", id[e.From], arrow, id[e.To])
		}
	}
	if len(cross) > 0 {
		fmt.Fprintf(&b, "  linkStyle %s stroke:#c0392b,stroke-width:2px,color:#c0392b\n", strings.Join(cross, ","))
	}
	var risky []string
	for n := range opts.Risky {
		if v, ok := id[n]; ok && opts.Risky[n] {
			risky = append(risky, v)
		}
	}
	if len(risky) > 0 {
		sort.Strings(risky)
		b.WriteString("  classDef risky fill:#fde2e2,stroke:#c0392b,stroke-width:2px,color:#000\n")
		fmt.Fprintf(&b, "  class %s risky\n", strings.Join(risky, ","))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func dotText(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s)
}

// DOT writes the graph in Graphviz format.
func DOT(w io.Writer, g *graph.Graph, opts GraphOptions) error {
	id := ids(g)
	var b strings.Builder
	b.WriteString("digraph federa {\n  rankdir=LR;\n  graph [fontname=\"Helvetica\"];\n  node [shape=box, style=rounded, fontname=\"Helvetica\"];\n  edge [fontname=\"Helvetica\", fontsize=10];\n")
	for _, gr := range groups(g) {
		fmt.Fprintf(&b, "  subgraph cluster_%s {\n    label=\"%s\";\n", gr.id, dotText(gr.label))
		for _, n := range gr.nodes {
			label := dotText(nodeLabel(g, n))
			if imp := impactOf(g, n); imp != "" {
				label += `\n` + imp
			}
			attrs := fmt.Sprintf("label=\"%s\"", label)
			if opts.Risky[n] {
				attrs += ", style=\"rounded,filled\", fillcolor=\"#fde2e2\", color=\"#c0392b\", penwidth=2"
			}
			fmt.Fprintf(&b, "    %s [%s];\n", id[n], attrs)
		}
		b.WriteString("  }\n")
	}
	for _, e := range sortedEdges(g) {
		var attrs []string
		st := styleOf(g, e)
		if st.label != "" {
			attrs = append(attrs, fmt.Sprintf("label=\"%s\"", dotText(st.label)))
		}
		if st.crossCloud {
			attrs = append(attrs, `color="#c0392b"`, `fontcolor="#c0392b"`, "penwidth=2")
		}
		if e.Verdict == string(fed.Conditional) {
			attrs = append(attrs, "style=dashed")
		}
		fmt.Fprintf(&b, "  %s -> %s", id[e.From], id[e.To])
		if len(attrs) > 0 {
			fmt.Fprintf(&b, " [%s]", strings.Join(attrs, ", "))
		}
		b.WriteString(";\n")
	}
	b.WriteString("}\n")
	_, err := io.WriteString(w, b.String())
	return err
}
