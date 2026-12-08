// Package spire models SPIRE registration entries and maps them to the
// Kubernetes service accounts they attest.
//
// Snapshot file (spire/<name>.json):
//
//	{
//	  "name": "prod",
//	  "issuer": "https://oidc-discovery.example.org",   // SPIRE OIDC Discovery Provider
//	  "clusters": ["eks-prod"],                         // kube contexts this server attests
//	  "entries": [ ...output of `spire-server entry show -output json`... ]
//	}
package spire

import (
	"encoding/json"
	"fmt"
	"strings"
)

type Server struct {
	Name     string   `json:"name"`
	Issuer   string   `json:"issuer"`
	Clusters []string `json:"clusters"`
	Entries  []Entry  `json:"entries"`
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
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("parse SPIRE snapshot: %w", err)
	}
	s := &Server{Name: raw.Name, Issuer: raw.Issuer, Clusters: raw.Clusters}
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
	Namespace      string   // "" = any namespace
	ServiceAccount string   // "" = any service account
	Extra          []string // other k8s selectors (pod labels, image, ...) that narrow it further
	IsK8s          bool     // false when the entry uses no k8s selectors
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
func (sc K8sScope) Matches(ns, sa string) (match, exact bool) {
	if !sc.IsK8s {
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
	return sc.IsK8s && sc.ServiceAccount == "" && len(sc.Extra) == 0
}
