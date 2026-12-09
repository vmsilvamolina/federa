package aws

import (
	"fmt"
	"strings"

	"github.com/vmsilvamolina/federa/internal/fed"
)

// Analyze runs the federation checks against every federated trust in the policy.
func Analyze(role string, p *TrustPolicy) []fed.Finding {
	return AnalyzeTrusts(role, p.FederatedTrusts())
}

// AnalyzeTrusts is Analyze on already extracted trusts, which may carry their
// provider's audiences (see WithProviders).
func AnalyzeTrusts(role string, trusts []FederatedTrust) []fed.Finding {
	var out []fed.Finding
	for _, ft := range trusts {
		add := func(id string, sev fed.Severity, msg string) {
			out = append(out, fed.Finding{ID: id, Severity: sev, Cloud: fed.AWS, Principal: role, Issuer: ft.Issuer, Message: msg})
		}

		subs, hasSub := ft.Conditions["sub"]
		if !hasSub {
			add(fed.FED001, fed.SevCritical, "no 'sub' condition: any identity issued by this provider can assume the role")
		} else {
			for _, c := range subs {
				for _, v := range c.Values {
					if strings.HasSuffix(c.Operator, "StringLike") && fed.HasWildcard(v) {
						add(fed.FED002, fed.SevHigh, fmt.Sprintf("wildcard 'sub' condition %q (%s)", v, fed.DescribeSubjectPattern(v)))
					}
				}
			}
		}

		auds, hasAud := ft.Conditions["aud"]
		switch {
		case hasAud:
		case ft.Audiences == nil:
			add(fed.FED003, fed.SevMedium, "no 'aud' condition: tokens minted for other audiences are accepted")
		case len(ft.Audiences) > 1:
			add(fed.FED003, fed.SevMedium, fmt.Sprintf("no 'aud' condition: tokens minted for any of the OIDC provider's %d audiences (%s) are accepted",
				len(ft.Audiences), strings.Join(ft.Audiences, ", ")))
		}
		if !hasAud {
			for _, v := range ft.Audiences {
				if owner, ok := fed.ForeignAudience(fed.AWS, v); ok {
					add(fed.FED007, fed.SevMedium, fmt.Sprintf("no 'aud' condition and the OIDC provider accepts audience %q, which belongs to %s: tokens minted for %s can be replayed here", v, owner, owner))
				}
			}
		}
		for _, c := range auds {
			for _, v := range c.Values {
				if !ft.AcceptsAudience(v) {
					continue // the provider rejects it before the condition is evaluated
				}
				if owner, ok := fed.ForeignAudience(fed.AWS, v); ok {
					add(fed.FED007, fed.SevMedium, fmt.Sprintf("accepts audience %q, which belongs to %s: tokens minted for %s can be replayed here", v, owner, owner))
				}
			}
		}
	}
	return out
}
