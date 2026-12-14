package snapshot

import (
	"fmt"
	"sort"
	"strings"

	"github.com/vmsilvamolina/federa/internal/azure"
	"github.com/vmsilvamolina/federa/internal/fed"
	"github.com/vmsilvamolina/federa/internal/gcp"
	"github.com/vmsilvamolina/federa/internal/graph"
	"github.com/vmsilvamolina/federa/internal/perm"
)

// Impacts returns what each cloud principal is allowed to do, by principal
// node ID. Principals whose permissions were not collected are left out.
func (s *Snapshot) Impacts() map[string]perm.Impact {
	out := map[string]perm.Impact{}
	for _, r := range s.AWS {
		if rp, ok := s.AWSPermissions[r.Name]; ok {
			out[PrincipalID(fed.AWS, r.Name)] = rp.Impact()
		}
	}
	cloudIDs := map[string]string{} // node ID -> annotation ID (SA email)
	for id, node := range s.PrincipalIDs {
		cloudIDs[node] = id
	}
	for _, sa := range s.GCP {
		node := PrincipalID(fed.GCP, sa.Name)
		email := cloudIDs[node]
		if email == "" && strings.Contains(sa.Name, "@") {
			email = sa.Name
		}
		if email == "" {
			continue
		}
		if im, ok := gcp.ServiceAccountImpact(email, s.GCPPermissions); ok {
			out[node] = im
		}
	}
	for _, id := range s.Azure {
		node := PrincipalID(fed.Azure, id.Name)
		if im, ok := azure.PrincipalImpact(s.ObjectIDs[node], s.AzurePermissions); ok {
			out[node] = im
		}
	}
	return out
}

// FED010: a federated principal that can administer its scope or escalate.
// Critical when its trust is also weak (FED001, FED002, FED007): then a
// workload it was not meant for can take that control.
func (s *Snapshot) privilegedPrincipals(trustFindings []fed.Finding) []fed.Finding {
	weak := map[string][]string{}
	for _, f := range trustFindings {
		if f.ID == fed.FED001 || f.ID == fed.FED002 || f.ID == fed.FED007 {
			k := PrincipalID(f.Cloud, f.Principal)
			if !contains(weak[k], f.ID) {
				weak[k] = append(weak[k], f.ID)
			}
		}
	}
	imps := s.Impacts()
	nodes := make([]string, 0, len(imps))
	for n := range imps {
		nodes = append(nodes, n)
	}
	sort.Strings(nodes)
	var out []fed.Finding
	for _, n := range nodes {
		im := imps[n]
		if im.Tier < perm.Privesc {
			continue
		}
		cloud, name, _ := strings.Cut(n, ":")
		what := "can change every resource in its scope"
		if im.Tier == perm.Privesc {
			what = "can grant itself other permissions or identities"
		}
		f := fed.Finding{ID: fed.FED010, Severity: fed.SevHigh, Cloud: fed.Cloud(cloud), Principal: name,
			Message: fmt.Sprintf("%s permissions: %s (%s); whoever can become it gets that", im.Tier, what, im.Summary())}
		if w := weak[n]; len(w) > 0 {
			f.Severity = fed.SevCritical
			f.Message += fmt.Sprintf(", and its trust is weak (%s)", strings.Join(w, ", "))
		}
		out = append(out, f)
	}
	return out
}

// annotateImpact records each principal's impact on its graph node.
func annotateImpact(g *graph.Graph, imps map[string]perm.Impact) {
	for id, im := range imps {
		n, ok := g.Nodes[id]
		if !ok {
			continue
		}
		attrs := map[string]string{"impact": im.Tier.String()}
		if sum := im.Summary(); sum != "" {
			attrs["permissions"] = sum
		}
		for k, v := range n.Attrs {
			attrs[k] = v
		}
		n.Attrs = attrs
		g.Nodes[id] = n
	}
}
