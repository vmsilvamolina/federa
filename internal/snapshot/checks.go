package snapshot

import (
	"fmt"
	"sort"
	"strings"

	"github.com/vmsilvamolina/federa/internal/fed"
	"github.com/vmsilvamolina/federa/internal/graph"
)

// GraphOptions tunes the graph-level checks.
type GraphOptions struct {
	// BlastRadius: FED006 fires when a principal is reachable from more
	// service accounts than this. It also fires for more than one namespace.
	BlastRadius int
}

// annotationCloud maps the Kubernetes annotation to the cloud it targets.
var annotationCloud = map[string]fed.Cloud{
	"eks.amazonaws.com/role-arn":        fed.AWS,
	"iam.gke.io/gcp-service-account":    fed.GCP,
	"azure.workload.identity/client-id": fed.Azure,
}

// GraphFindings runs the checks that need clusters and the identity graph:
// FED004 (shared issuer), FED005 (broken annotation), FED006 (blast radius)
// and FED008 (issuer not matching any collected cluster).
func (s *Snapshot) GraphFindings(g *graph.Graph, opts GraphOptions) []fed.Finding {
	if len(s.Clusters) == 0 {
		return nil
	}
	var out []fed.Finding
	out = append(out, s.sharedIssuers()...)
	out = append(out, s.brokenAnnotations(g)...)
	out = append(out, blastRadius(g, opts.BlastRadius)...)
	out = append(out, s.orphanIssuers()...)
	return out
}

// FED004
func (s *Snapshot) sharedIssuers() []fed.Finding {
	byIssuer := map[string][]string{}
	for _, c := range s.Clusters {
		if c.Issuer == "" {
			continue
		}
		n := fed.NormalizeIssuer(c.Issuer)
		byIssuer[n] = append(byIssuer[n], c.Name)
	}
	var out []fed.Finding
	for iss, clusters := range byIssuer {
		if len(clusters) < 2 {
			continue
		}
		sort.Strings(clusters)
		out = append(out, fed.Finding{
			ID: fed.FED004, Severity: fed.SevHigh, Cloud: fed.K8s,
			Principal: strings.Join(clusters, ","), Issuer: iss,
			Message: fmt.Sprintf("clusters %s share one issuer: a token from any of them is accepted wherever another is trusted (e.g. dev -> prod)", strings.Join(clusters, ", ")),
		})
	}
	return out
}

// resolveAnnotation maps an annotation value to a principal node ID.
func (s *Snapshot) resolveAnnotation(g *graph.Graph, cloud fed.Cloud, value string) (string, bool) {
	if id, ok := s.PrincipalIDs[value]; ok {
		_, exists := g.Nodes[id]
		return id, exists
	}
	var name string
	switch cloud {
	case fed.AWS: // arn:aws:iam::123:role/path/name
		name = value[strings.LastIndex(value, "/")+1:]
	case fed.GCP: // sa@project.iam.gserviceaccount.com
		name = value
	default: // Azure client IDs need the manifest
		return "", false
	}
	id := PrincipalID(cloud, name)
	_, ok := g.Nodes[id]
	return id, ok
}

// FED005
func (s *Snapshot) brokenAnnotations(g *graph.Graph) []fed.Finding {
	var out []fed.Finding
	for _, c := range s.Clusters {
		for _, sa := range c.ServiceAccounts {
			from := SAID(c.Name, sa.Namespace, sa.Name)
			keys := make([]string, 0, len(sa.Annotations))
			for k := range sa.Annotations {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, key := range keys {
				cloud, ok := annotationCloud[key]
				if !ok {
					continue
				}
				val := sa.Annotations[key]
				to, ok := s.resolveAnnotation(g, cloud, val)
				if !ok {
					continue // principal not in snapshot: nothing to compare against
				}
				if reachesWithDefaultAudience(g, from, to, cloud) {
					continue
				}
				out = append(out, fed.Finding{
					ID: fed.FED005, Severity: fed.SevMedium, Cloud: cloud, Principal: strings.TrimPrefix(to, string(cloud)+":"),
					Issuer: c.Issuer,
					Message: fmt.Sprintf("%s is annotated %s=%s but the principal's trust does not accept it: broken workload or stale annotation",
						strings.TrimPrefix(from, "k8s:"), key, val),
				})
			}
		}
	}
	return out
}

// reachesWithDefaultAudience: the mutating webhooks (EKS pod identity webhook,
// Azure workload identity) request the cloud default audience; GKE uses the
// pool default. Reaching the principal only through an exotic audience
// still means the annotated setup is broken.
func reachesWithDefaultAudience(g *graph.Graph, from, to string, cloud fed.Cloud) bool {
	for _, e := range g.Out(from) {
		if e.To != to {
			continue
		}
		for _, a := range e.Audiences {
			if a == "default" || a == fed.DefaultAudience[cloud] {
				return true
			}
		}
	}
	return false
}

// FED006
func blastRadius(g *graph.Graph, limit int) []fed.Finding {
	if limit <= 0 {
		limit = 5
	}
	var out []fed.Finding
	for _, id := range g.NodesOfKind(graph.KindCloudPrincipal) {
		var sas []string
		nss := map[string]bool{}
		for _, e := range g.In(id) {
			if e.Verdict != string(fed.Allowed) {
				continue
			}
			sas = append(sas, strings.TrimPrefix(e.From, "k8s:"))
			if n, ok := g.Nodes[e.From]; ok {
				ns := n.Attrs["cluster"] + "/" + strings.Split(strings.TrimPrefix(n.Attrs["subject"], "system:serviceaccount:"), ":")[0]
				nss[ns] = true
			}
		}
		if len(sas) <= limit && len(nss) <= 1 {
			continue
		}
		sort.Strings(sas)
		sample := sas
		if len(sample) > 3 {
			sample = append(append([]string{}, sas[:3]...), "...")
		}
		node := g.Nodes[id]
		out = append(out, fed.Finding{
			ID: fed.FED006, Severity: fed.SevHigh, Cloud: fed.Cloud(node.Cloud),
			Principal: strings.TrimPrefix(id, node.Cloud+":"),
			Message: fmt.Sprintf("reachable from %d service accounts in %d namespaces (%s)",
				len(sas), len(nss), strings.Join(sample, ", ")),
		})
	}
	return out
}

// FED008
func (s *Snapshot) orphanIssuers() []fed.Finding {
	known := map[string]bool{}
	for _, c := range s.Clusters {
		if c.Issuer != "" {
			known[fed.NormalizeIssuer(c.Issuer)] = true
		}
	}
	seen := map[string]bool{}
	var out []fed.Finding
	add := func(cloud fed.Cloud, principal, issuer string) {
		n := fed.NormalizeIssuer(issuer)
		if n == "" || known[n] || fed.IsMultiTenantIssuer(n) {
			return
		}
		key := string(cloud) + "|" + principal + "|" + n
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, fed.Finding{
			ID: fed.FED008, Severity: fed.SevMedium, Cloud: cloud, Principal: principal, Issuer: n,
			Message: "trusted issuer matches no collected cluster: collect it, or remove the trust if the cluster is gone (a dangling self-hosted issuer URL can be re-registered by someone else)",
		})
	}
	for _, r := range s.AWS {
		for _, ft := range r.Policy.FederatedTrusts() {
			add(fed.AWS, r.Name, ft.Issuer)
		}
	}
	for _, p := range s.GCPProviders {
		if !p.Disabled {
			add(fed.GCP, p.Name, p.Issuer())
		}
	}
	for _, id := range s.Azure {
		for _, c := range id.Credentials {
			add(fed.Azure, id.Name, c.Issuer)
		}
	}
	return out
}
