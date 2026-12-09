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

// GraphFindings runs the checks that need clusters or SPIRE and the identity
// graph: FED004 (shared issuer), FED005 (broken annotation), FED006 (blast
// radius), FED008 (issuer matching no collected source) and FED009
// (namespace-wide SPIRE entry that reaches cloud principals).
func (s *Snapshot) GraphFindings(g *graph.Graph, opts GraphOptions) []fed.Finding {
	if len(s.Clusters) == 0 && len(s.SPIRE) == 0 {
		return nil
	}
	var out []fed.Finding
	out = append(out, s.sharedIssuers()...)
	out = append(out, s.brokenAnnotations(g)...)
	out = append(out, blastRadius(g, opts.BlastRadius)...)
	out = append(out, s.orphanIssuers()...)
	out = append(out, s.namespaceWideEntries(g)...)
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

// annotationScope is the AWS account or GCP project an annotation value
// points into ("" when it can't be told, e.g. Azure client IDs).
func annotationScope(cloud fed.Cloud, value string) string {
	switch cloud {
	case fed.AWS: // arn:aws:iam::123:role/name
		if p := strings.Split(value, ":"); len(p) >= 6 && p[2] == "iam" && p[4] != "" {
			return "AWS account " + p[4]
		}
	case fed.GCP: // sa@project.iam.gserviceaccount.com
		if i := strings.LastIndex(value, "@"); i >= 0 && strings.HasSuffix(value, ".iam.gserviceaccount.com") {
			return "GCP project " + strings.TrimSuffix(value[i+1:], ".iam.gserviceaccount.com")
		}
	}
	return ""
}

// collectedScopes: accounts and projects that collect read (known from
// the principal IDs in the manifest).
func (s *Snapshot) collectedScopes() map[string]bool {
	m := map[string]bool{}
	for id, node := range s.PrincipalIDs {
		cloud := fed.Cloud(node[:strings.Index(node+":", ":")])
		if sc := annotationScope(cloud, id); sc != "" {
			m[sc] = true
		}
	}
	return m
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
	collected := s.collectedScopes()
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
					// Unknown principal. If its account or project was
					// collected, collect kept every federated principal
					// there: this one is deleted or has no federation.
					if sc := annotationScope(cloud, val); sc != "" && collected[sc] {
						out = append(out, fed.Finding{
							ID: fed.FED005, Severity: fed.SevMedium, Cloud: cloud, Principal: val,
							Issuer:   c.Issuer,
							Resource: &fed.Resource{Cluster: c.Name, Kind: "ServiceAccount", Namespace: sa.Namespace, Name: sa.Name},
							Message: fmt.Sprintf("%s is annotated %s=%s but %s has no such federated principal: deleted, or not set up for federation (stale annotation)",
								strings.TrimPrefix(from, "k8s:"), key, val, sc),
						})
					}
					continue
				}
				if reachesWithDefaultAudience(g, from, to, cloud) {
					continue
				}
				out = append(out, fed.Finding{
					ID: fed.FED005, Severity: fed.SevMedium, Cloud: cloud, Principal: strings.TrimPrefix(to, string(cloud)+":"),
					Issuer:   c.Issuer,
					Resource: &fed.Resource{Cluster: c.Name, Kind: "ServiceAccount", Namespace: sa.Namespace, Name: sa.Name},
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
		// Count service accounts reaching the principal directly or through
		// a SPIFFE ID; only fully allowed paths count.
		seen := map[string]bool{}
		var sas []string
		nss := map[string]bool{}
		for _, r := range WhoCan(g, id) {
			n, ok := g.Nodes[r.Node]
			if !ok || n.Kind != graph.KindServiceAccount || r.Verdict != string(fed.Allowed) || seen[r.Node] {
				continue
			}
			seen[r.Node] = true
			sas = append(sas, strings.TrimPrefix(r.Node, "k8s:"))
			nss[n.Attrs["cluster"]+"/"+n.Attrs["namespace"]] = true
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
	for _, srv := range s.SPIRE {
		if srv.Issuer != "" {
			known[fed.NormalizeIssuer(srv.Issuer)] = true
		}
	}
	seen := map[string]bool{}
	var out []fed.Finding
	add := func(cloud fed.Cloud, principal, issuer string) {
		n := fed.NormalizeIssuer(issuer)
		if n == "" || known[n] || fed.IsMultiTenantIssuer(n) || fed.IsIdentityProviderIssuer(n) {
			return
		}
		key := string(cloud) + "|" + principal + "|" + n
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, fed.Finding{
			ID: fed.FED008, Severity: fed.SevMedium, Cloud: cloud, Principal: principal, Issuer: n,
			Message: "trusted issuer matches no collected cluster or SPIRE server: collect it, or remove the trust if the cluster is gone (a dangling self-hosted issuer URL can be re-registered by someone else)",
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

// FED009
func (s *Snapshot) namespaceWideEntries(g *graph.Graph) []fed.Finding {
	var out []fed.Finding
	for _, srv := range s.SPIRE {
		for _, e := range srv.Entries {
			if e.IsNodeEntry() {
				continue
			}
			sc := srv.ScopeOf(e)
			if !sc.NamespaceWide() {
				continue
			}
			id := e.SPIFFEID.String()
			var targets []string
			for _, r := range CanBecome(g, id) {
				targets = append(targets, r.Node)
			}
			if len(targets) == 0 {
				continue
			}
			scope := "every service account in namespace " + sc.Namespace
			if sc.Namespace == "" {
				scope = "every service account in every namespace"
			}
			out = append(out, fed.Finding{
				ID: fed.FED009, Severity: fed.SevHigh, Cloud: fed.SPIFFE, Principal: id, Issuer: fed.NormalizeIssuer(srv.Issuer),
				Message: fmt.Sprintf("SPIRE entry %s gives this SPIFFE ID to %s (no k8s:sa or pod selector), and it can become %s",
					e.ID, scope, strings.Join(targets, ", ")),
			})
		}
		// spire-controller-manager entries are per pod: a namespace-wide
		// template shows up as one SPIFFE ID on pods of several SAs.
		shared := srv.SharedPodIDs()
		ids := make([]string, 0, len(shared))
		for id := range shared {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			var targets []string
			for _, r := range CanBecome(g, id) {
				targets = append(targets, r.Node)
			}
			if len(targets) == 0 {
				continue
			}
			out = append(out, fed.Finding{
				ID: fed.FED009, Severity: fed.SevHigh, Cloud: fed.SPIFFE, Principal: id, Issuer: fed.NormalizeIssuer(srv.Issuer),
				Message: fmt.Sprintf("SPIRE gives this SPIFFE ID to pods of %d service accounts (%s): its ClusterSPIFFEID template lacks .PodSpec.ServiceAccountName, and it can become %s",
					len(shared[id]), strings.Join(shared[id], ", "), strings.Join(targets, ", ")),
			})
		}
	}
	return out
}
