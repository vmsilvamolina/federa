// Package spire models SPIRE registration entries and maps them to the
// Kubernetes service accounts they attest.
//
// Snapshot file (spire/<name>.json):
//
//	{
//	  "name": "prod",
//	  "issuer": "https://oidc-discovery.example.org",   // SPIRE OIDC Discovery Provider
//	  "clusters": ["eks-prod"],                         // kube contexts this server attests
//	  "entries": [ ...output of `spire-server entry show -output json`... ],
//	  "pods": {"<uid>": {"cluster": "eks-prod", "namespace": "payments", "serviceAccount": "api"}}
//	}
//
// spire-controller-manager registers one entry per pod, selected only by
// k8s:pod-uid. "pods" resolves those UIDs to the pod's cluster, namespace
// and service account (collect reads it from the attested clusters).
package spire

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

type Server struct {
	Name     string         `json:"name"`
	Issuer   string         `json:"issuer"`
	Clusters []string       `json:"clusters"`
	Entries  []Entry        `json:"entries"`
	Pods     map[string]Pod `json:"pods,omitempty"`
}

// Pod is what a k8s:pod-uid selector stands for.
type Pod struct {
	Cluster        string `json:"cluster"`
	Namespace      string `json:"namespace"`
	ServiceAccount string `json:"serviceAccount"`
}

// PodUIDSelector is the selector spire-controller-manager puts on the
// entries it creates.
const PodUIDSelector = "pod-uid:"

// PodUIDs lists the pod UIDs the entries select on.
func (s *Server) PodUIDs() []string {
	var out []string
	for _, e := range s.Entries {
		for _, sel := range e.Selectors {
			if sel.Type == "k8s" && strings.HasPrefix(sel.Value, PodUIDSelector) {
				out = append(out, strings.TrimPrefix(sel.Value, PodUIDSelector))
			}
		}
	}
	return out
}

type ID struct {
	TrustDomain string `json:"trust_domain"`
	Path        string `json:"path"`
}

func (id ID) String() string {
	if id.TrustDomain == "" {
		return ""
	}
	return "spiffe://" + id.TrustDomain + id.Path
}

type Selector struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

func (s Selector) String() string { return s.Type + ":" + s.Value }

type Entry struct {
	ID        string     `json:"id"`
	SPIFFEID  ID         `json:"spiffe_id"`
	ParentID  ID         `json:"parent_id"`
	Selectors []Selector `json:"selectors"`
	Admin     bool       `json:"admin,omitempty"`
}

// Parse reads a SPIRE snapshot. "entries" may also be the full
// `entry show -output json` object ({"entries":[...]}).
func Parse(b []byte) (*Server, error) {
	var raw struct {
		Name     string          `json:"name"`
		Issuer   string          `json:"issuer"`
		Clusters []string        `json:"clusters"`
		Entries  json.RawMessage `json:"entries"`
		Pods     map[string]Pod  `json:"pods"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("parse SPIRE snapshot: %w", err)
	}
	s := &Server{Name: raw.Name, Issuer: raw.Issuer, Clusters: raw.Clusters, Pods: raw.Pods}
	if len(raw.Entries) == 0 {
		return s, nil
	}
	if err := json.Unmarshal(raw.Entries, &s.Entries); err != nil {
		var wrapped struct {
			Entries []Entry `json:"entries"`
		}
		if err2 := json.Unmarshal(raw.Entries, &wrapped); err2 != nil {
			return nil, fmt.Errorf("parse SPIRE entries: %w", err)
		}
		s.Entries = wrapped.Entries
	}
	return s, nil
}

// IsNodeEntry reports whether the entry identifies agents (nodes), not workloads.
func (e Entry) IsNodeEntry() bool {
	return e.ParentID.Path == "/spire/server"
}

// K8sScope summarizes how an entry selects Kubernetes workloads.
type K8sScope struct {
	Cluster        string   // "" = any attested cluster; set for pod-bound entries
	Namespace      string   // "" = any namespace
	ServiceAccount string   // "" = any service account
	Extra          []string // other k8s selectors (pod labels, image, ...) that narrow it further
	IsK8s          bool     // false when the entry uses no k8s selectors
	PodBound       bool     // selected by k8s:pod-uid: one pod, resolved to its service account
}

// ScopeOf is Entry.Scope with k8s:pod-uid selectors resolved through
// s.Pods. An entry for a pod that is gone (or wasn't collected) selects
// nothing.
func (s *Server) ScopeOf(e Entry) K8sScope {
	sc := e.Scope()
	var extra []string
	for _, x := range sc.Extra {
		if !strings.HasPrefix(x, "k8s:"+PodUIDSelector) {
			extra = append(extra, x)
			continue
		}
		pod, ok := s.Pods[strings.TrimPrefix(x, "k8s:"+PodUIDSelector)]
		if !ok {
			return K8sScope{}
		}
		sc.PodBound = true
		sc.Cluster, sc.Namespace, sc.ServiceAccount = pod.Cluster, pod.Namespace, pod.ServiceAccount
	}
	sc.Extra = extra
	return sc
}

// Scope reads the k8s selectors of a workload entry.
func (e Entry) Scope() K8sScope {
	var sc K8sScope
	for _, s := range e.Selectors {
		if s.Type != "k8s" {
			sc.Extra = append(sc.Extra, s.String())
			continue
		}
		sc.IsK8s = true
		switch {
		case strings.HasPrefix(s.Value, "ns:"):
			sc.Namespace = strings.TrimPrefix(s.Value, "ns:")
		case strings.HasPrefix(s.Value, "sa:"):
			sc.ServiceAccount = strings.TrimPrefix(s.Value, "sa:")
		default:
			sc.Extra = append(sc.Extra, s.String())
		}
	}
	return sc
}

// Matches reports whether a pod running as ns/sa can receive this entry's
// SVID. exact=false means the entry has extra selectors that depend on the
// pod (labels, image, node...), so a pod with that SA may or may not match.
func (sc K8sScope) Matches(cluster, ns, sa string) (match, exact bool) {
	if !sc.IsK8s {
		return false, false
	}
	if sc.Cluster != "" && sc.Cluster != cluster {
		return false, false
	}
	if sc.Namespace != "" && sc.Namespace != ns {
		return false, false
	}
	if sc.ServiceAccount != "" && sc.ServiceAccount != sa {
		return false, false
	}
	return true, len(sc.Extra) == 0
}

// NamespaceWide is true when any service account in a namespace (or any
// namespace) gets the identity with no further narrowing.
func (sc K8sScope) NamespaceWide() bool {
	return sc.IsK8s && !sc.PodBound && sc.ServiceAccount == "" && len(sc.Extra) == 0
}

// SharedPodIDs: SPIFFE IDs that pod-bound entries give to pods of more
// than one service account (a ClusterSPIFFEID template without
// .PodSpec.ServiceAccountName), with the sorted "cluster/ns/sa" list.
func (s *Server) SharedPodIDs() map[string][]string {
	byID := map[string]map[string]bool{}
	for _, e := range s.Entries {
		sc := s.ScopeOf(e)
		if !sc.PodBound {
			continue
		}
		id := e.SPIFFEID.String()
		if byID[id] == nil {
			byID[id] = map[string]bool{}
		}
		byID[id][sc.Cluster+"/"+sc.Namespace+"/"+sc.ServiceAccount] = true
	}
	out := map[string][]string{}
	for id, sas := range byID {
		if len(sas) < 2 {
			continue
		}
		for sa := range sas {
			out[id] = append(out[id], sa)
		}
		sort.Strings(out[id])
	}
	return out
}
