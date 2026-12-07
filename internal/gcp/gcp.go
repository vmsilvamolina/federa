// Package gcp analyzes service account IAM policies and Workload Identity
// Federation providers for federation risks.
//
// Inputs (offline):
//
//	gcloud iam service-accounts get-iam-policy SA_EMAIL --format=json
//	gcloud iam workload-identity-pools providers describe P --workload-identity-pool=POOL --location=global --format=json
//	gcloud iam workload-identity-pools providers list --workload-identity-pool=POOL --location=global --format=json
package gcp

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Roles that let a federated identity act as the service account.
var impersonationRoles = map[string]bool{
	"roles/iam.workloadIdentityUser":       true,
	"roles/iam.serviceAccountTokenCreator": true,
}

type Policy struct {
	Bindings []Binding `json:"bindings"`
}

type Binding struct {
	Role      string     `json:"role"`
	Members   []string   `json:"members"`
	Condition *Condition `json:"condition,omitempty"`
}

type Condition struct {
	Title      string `json:"title"`
	Expression string `json:"expression"`
}

type Provider struct {
	Name               string            `json:"name"`
	Disabled           bool              `json:"disabled"`
	AttributeMapping   map[string]string `json:"attributeMapping"`
	AttributeCondition string            `json:"attributeCondition"`
	OIDC               *struct {
		IssuerURI        string   `json:"issuerUri"`
		AllowedAudiences []string `json:"allowedAudiences"`
	} `json:"oidc"`
}

// Pool returns the workload identity pool ID the provider belongs to.
func (p Provider) Pool() string { return segmentAfter(p.Name, "workloadIdentityPools/") }

func (p Provider) Issuer() string {
	if p.OIDC == nil {
		return ""
	}
	return p.OIDC.IssuerURI
}

// AcceptsAudience applies GCP STS rules: with allowedAudiences set only those
// are accepted; otherwise only the provider's own resource URL. An empty aud
// means "the provider default audience".
func (p Provider) AcceptsAudience(aud string) bool {
	var allowed []string
	if p.OIDC != nil {
		allowed = p.OIDC.AllowedAudiences
	}
	if len(allowed) == 0 {
		return aud == "" ||
			aud == "//iam.googleapis.com/"+p.Name ||
			aud == "https://iam.googleapis.com/"+p.Name
	}
	for _, a := range allowed {
		if a == aud {
			return true
		}
	}
	return false
}

func ParsePolicy(b []byte) (*Policy, error) {
	var p Policy
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("parse IAM policy: %w", err)
	}
	return &p, nil
}

// ParseProviders accepts a single provider object or a list.
func ParseProviders(b []byte) ([]Provider, error) {
	var many []Provider
	if err := json.Unmarshal(b, &many); err == nil {
		return many, nil
	}
	var one Provider
	if err := json.Unmarshal(b, &one); err != nil {
		return nil, fmt.Errorf("parse WIF provider: %w", err)
	}
	return []Provider{one}, nil
}

type MemberKind int

const (
	MemberOther     MemberKind = iota
	MemberGKESA                // serviceAccount:PROJECT.svc.id.goog[ns/ksa]
	MemberPrincipal            // principal://.../workloadIdentityPools/POOL/subject/SUB
	MemberPoolAll              // principalSet://.../workloadIdentityPools/POOL/*
	MemberNamespace            // principalSet://.../workloadIdentityPools/PROJECT.svc.id.goog/namespace/NS
	MemberAttribute            // principalSet://.../workloadIdentityPools/POOL/attribute.NAME/VALUE, group/G, ...
)

type Member struct {
	Raw   string
	Kind  MemberKind
	Pool  string
	Value string // subject, namespace or attribute expression
}

// IsGKEPool reports whether the pool is a GKE Workload Identity pool.
func IsGKEPool(pool string) bool { return strings.HasSuffix(pool, ".svc.id.goog") }

func ParseMember(m string) Member {
	out := Member{Raw: m}
	switch {
	case strings.HasPrefix(m, "serviceAccount:") && strings.Contains(m, ".svc.id.goog["):
		rest := strings.TrimPrefix(m, "serviceAccount:")
		i := strings.Index(rest, "[")
		out.Kind = MemberGKESA
		out.Pool = rest[:i]
		out.Value = strings.TrimSuffix(rest[i+1:], "]")
	case strings.HasPrefix(m, "principal://"):
		pool, tail := splitPool(m)
		if strings.HasPrefix(tail, "subject/") {
			out.Kind = MemberPrincipal
			out.Pool = pool
			out.Value = strings.TrimPrefix(tail, "subject/")
		}
	case strings.HasPrefix(m, "principalSet://"):
		pool, tail := splitPool(m)
		out.Pool = pool
		switch {
		case tail == "*":
			out.Kind = MemberPoolAll
		case strings.HasPrefix(tail, "namespace/"):
			out.Kind = MemberNamespace
			out.Value = strings.TrimPrefix(tail, "namespace/")
		case tail != "":
			out.Kind = MemberAttribute
			out.Value = tail
		}
	}
	return out
}

// splitPool splits ".../workloadIdentityPools/POOL/<tail>" into POOL and tail.
func splitPool(m string) (pool, tail string) {
	rest := segmentAfterFull(m, "workloadIdentityPools/")
	i := strings.Index(rest, "/")
	if i < 0 {
		return rest, ""
	}
	return rest[:i], rest[i+1:]
}

func segmentAfterFull(s, marker string) string {
	i := strings.Index(s, marker)
	if i < 0 {
		return ""
	}
	return s[i+len(marker):]
}

func segmentAfter(s, marker string) string {
	rest := segmentAfterFull(s, marker)
	if i := strings.Index(rest, "/"); i >= 0 {
		return rest[:i]
	}
	return rest
}

// FederatedMembers returns the federated members of impersonation bindings.
func (p *Policy) FederatedMembers() []BoundMember {
	var out []BoundMember
	for _, b := range p.Bindings {
		if !impersonationRoles[b.Role] {
			continue
		}
		for _, raw := range b.Members {
			m := ParseMember(raw)
			if m.Kind == MemberOther {
				continue
			}
			out = append(out, BoundMember{Member: m, Role: b.Role, Condition: b.Condition})
		}
	}
	return out
}

type BoundMember struct {
	Member
	Role      string
	Condition *Condition
}

// Multi-tenant issuers: anyone with an account on the platform can mint a
// token, so a provider without attributeCondition trusts the whole platform.
var multiTenantIssuers = []string{
	"token.actions.githubusercontent.com",
	"gitlab.com",
	"app.terraform.io",
}

func isMultiTenant(issuer string) bool {
	for _, mt := range multiTenantIssuers {
		if strings.Contains(issuer, mt) {
			return true
		}
	}
	return false
}
