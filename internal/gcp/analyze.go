package gcp

import (
	"fmt"

	"github.com/vmsilvamolina/federa/internal/fed"
)

func providersByPool(providers []Provider) map[string][]Provider {
	m := map[string][]Provider{}
	for _, p := range providers {
		if p.Disabled {
			continue
		}
		m[p.Pool()] = append(m[p.Pool()], p)
	}
	return m
}

// AnalyzePolicy checks a service account policy. Providers give context for
// pool-wide grants; provider-level problems are reported by AnalyzeProviders.
func AnalyzePolicy(sa string, p *Policy, providers []Provider) []fed.Finding {
	var out []fed.Finding
	add := func(id string, sev fed.Severity, issuer, msg string) {
		out = append(out, fed.Finding{ID: id, Severity: sev, Cloud: fed.GCP, Principal: sa, Issuer: issuer, Message: msg})
	}
	byPool := providersByPool(providers)

	for _, m := range p.FederatedMembers() {
		switch m.Kind {
		case MemberPoolAll:
			if IsGKEPool(m.Pool) {
				add(fed.FED002, fed.SevHigh, m.Pool, fmt.Sprintf("%s granted to every Kubernetes service account in every GKE cluster of pool %s", m.Role, m.Pool))
				continue
			}
			provs := byPool[m.Pool]
			if len(provs) == 0 {
				add(fed.FED002, fed.SevHigh, m.Pool, fmt.Sprintf("%s granted to the whole pool %s (pass the pool providers to evaluate who that is)", m.Role, m.Pool))
				continue
			}
			for _, pv := range provs {
				if pv.AttributeCondition == "" {
					add(fed.FED001, fed.SevCritical, pv.Issuer(), fmt.Sprintf("%s granted to the whole pool %s and provider %s has no attributeCondition: any identity from the issuer can impersonate", m.Role, m.Pool, segmentAfter(pv.Name, "providers/")))
				} else {
					add(fed.FED002, fed.SevHigh, pv.Issuer(), fmt.Sprintf("%s granted to the whole pool %s, gated only by attributeCondition %q", m.Role, m.Pool, pv.AttributeCondition))
				}
			}
		case MemberNamespace:
			add(fed.FED002, fed.SevHigh, m.Pool, fmt.Sprintf("%s granted to every service account in namespace %q (all clusters of %s)", m.Role, m.Value, m.Pool))
		}
	}

	return out
}

// AnalyzeProviders checks Workload Identity Federation providers on their own.
func AnalyzeProviders(providers []Provider) []fed.Finding {
	var out []fed.Finding
	for _, pv := range providers {
		if pv.Disabled {
			continue
		}
		add := func(id string, sev fed.Severity, issuer, msg string) {
			out = append(out, fed.Finding{ID: id, Severity: sev, Cloud: fed.GCP, Principal: pv.Name, Issuer: issuer, Message: msg})
		}
		name := segmentAfter(pv.Name, "providers/")
		if pv.AttributeCondition == "" && fed.IsMultiTenantIssuer(pv.Issuer()) {
			add(fed.FED001, fed.SevCritical, pv.Issuer(), fmt.Sprintf("provider %s trusts a multi-tenant issuer with no attributeCondition: any account on that platform can mint accepted tokens", name))
		}
		if pv.OIDC != nil {
			for _, a := range pv.OIDC.AllowedAudiences {
				if owner, ok := fed.ForeignAudience(fed.GCP, a); ok {
					add(fed.FED007, fed.SevMedium, pv.Issuer(), fmt.Sprintf("provider %s accepts audience %q, which belongs to %s: tokens minted for %s can be replayed here", name, a, owner, owner))
				}
			}
		}
	}
	return out
}

// Evaluate tests a token against every federated member of the policy.
func Evaluate(sa string, p *Policy, providers []Provider, tok fed.Token) []fed.Access {
	return EvaluateMembers(sa, p.FederatedMembers(), ProvidersByPool(providers), tok)
}

// ProvidersByPool groups enabled providers by pool, for EvaluateMembers.
func ProvidersByPool(providers []Provider) map[string][]Provider { return providersByPool(providers) }

// EvaluateMembers is Evaluate on already extracted members and grouped
// providers, for callers that evaluate many tokens.
func EvaluateMembers(sa string, members []BoundMember, byPool map[string][]Provider, tok fed.Token) []fed.Access {
	ns, ksa, isKSA := fed.KSA(tok.Sub)
	var out []fed.Access

	for _, m := range members {
		acc := fed.Access{Cloud: fed.GCP, Principal: sa, Via: m.Pool, Verdict: fed.Denied}
		gke := IsGKEPool(m.Pool)
		// GKE pools only trust GKE clusters of the same project.
		if gke && tok.Issuer != "" && !IsGKEIssuerFor(tok.Issuer, m.Pool) {
			continue
		}

		// For external pools with known providers, the token issuer must match one.
		var prov *Provider
		if !gke {
			if provs := byPool[m.Pool]; len(provs) > 0 {
				for i := range provs {
					if fed.IssuerMatches(tok.Issuer, provs[i].Issuer()) {
						prov = &provs[i]
						break
					}
				}
				if prov == nil {
					continue // token issuer is not trusted by this pool
				}
				acc.Via = m.Pool + " (" + prov.Issuer() + ")"
				if !prov.AcceptsAudience(tok.Aud) {
					continue
				}
			}
		}

		switch m.Kind {
		case MemberGKESA:
			if isKSA && m.Value == ns+"/"+ksa {
				acc.Verdict = fed.Allowed
			}
		case MemberNamespace:
			if isKSA && m.Value == ns {
				acc.Verdict = fed.Allowed
			}
		case MemberPrincipal:
			if gke {
				if isKSA && m.Value == "ns/"+ns+"/sa/"+ksa {
					acc.Verdict = fed.Allowed
				}
			} else if m.Value == tok.Sub {
				acc.Verdict = fed.Allowed
				if prov != nil && prov.AttributeMapping["google.subject"] != "assertion.sub" {
					acc.Verdict = fed.Conditional
					acc.Note = fmt.Sprintf("google.subject is mapped from %q, not assertion.sub", prov.AttributeMapping["google.subject"])
				} else if prov == nil {
					acc.Note = "assumes google.subject=assertion.sub (provider not supplied)"
				}
			}
		case MemberPoolAll:
			switch {
			case gke:
				if isKSA {
					acc.Verdict = fed.Allowed
				}
			case prov == nil:
				acc.Verdict = fed.Conditional
				acc.Note = "whole pool trusted; pool providers not supplied"
			case prov.AttributeCondition == "":
				acc.Verdict = fed.Allowed
			default:
				acc.Verdict = fed.Conditional
				acc.Note = "attributeCondition: " + prov.AttributeCondition
			}
		case MemberAttribute:
			acc.Verdict = fed.Conditional
			acc.Note = "principalSet " + m.Value + " depends on mapped attributes"
		}

		if acc.Verdict == fed.Denied {
			continue
		}
		if prov != nil && prov.AttributeCondition != "" && acc.Verdict == fed.Allowed && m.Kind != MemberPoolAll {
			acc.Verdict = fed.Conditional
			acc.Note = "attributeCondition: " + prov.AttributeCondition
		}
		if m.Condition != nil {
			acc.Verdict = fed.Conditional
			acc.Note = "IAM condition: " + m.Condition.Expression
		}
		out = append(out, acc)
	}

	if len(out) == 0 {
		out = append(out, fed.Access{Cloud: fed.GCP, Principal: sa, Via: "-", Verdict: fed.Denied})
	}
	return out
}
