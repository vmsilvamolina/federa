// Package aws analyzes IAM role trust policies for OIDC federation.
package aws

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/vmsilvamolina/federa/internal/fed"
)

// TrustPolicy is the subset of an IAM policy document needed for federation analysis.
type TrustPolicy struct {
	Version   string      `json:"Version"`
	Statement []Statement `json:"Statement"`
}

type Statement struct {
	Effect    string                              `json:"Effect"`
	Principal Principal                           `json:"Principal"`
	Action    StringOrSlice                       `json:"Action"`
	Condition map[string]map[string]StringOrSlice `json:"Condition"`
}

type Principal struct {
	Federated StringOrSlice `json:"Federated"`
}

// StringOrSlice accepts both "x" and ["x","y"] JSON forms used by IAM.
type StringOrSlice []string

func (s *StringOrSlice) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*s = []string{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*s = many
	return nil
}

// ParseTrustPolicy parses a trust policy document. The IAM API returns it
// URL-encoded, so encoded input is accepted too. Output of
// `aws iam get-role` ({"Role":{"AssumeRolePolicyDocument":...}}) is accepted as well.
func ParseTrustPolicy(doc string) (*TrustPolicy, error) {
	doc = strings.TrimSpace(doc)
	if strings.HasPrefix(doc, "%7B") {
		dec, err := url.QueryUnescape(doc)
		if err != nil {
			return nil, fmt.Errorf("url-decode trust policy: %w", err)
		}
		doc = dec
	}
	var wrapped struct {
		Role struct {
			AssumeRolePolicyDocument json.RawMessage `json:"AssumeRolePolicyDocument"`
		} `json:"Role"`
	}
	if err := json.Unmarshal([]byte(doc), &wrapped); err == nil && len(wrapped.Role.AssumeRolePolicyDocument) > 0 {
		inner := wrapped.Role.AssumeRolePolicyDocument
		var s string
		if json.Unmarshal(inner, &s) == nil { // still URL-encoded string
			return ParseTrustPolicy(s)
		}
		doc = string(inner)
	}
	var p TrustPolicy
	if err := json.Unmarshal([]byte(doc), &p); err != nil {
		return nil, fmt.Errorf("parse trust policy: %w", err)
	}
	return &p, nil
}

// FederatedTrust is one OIDC federation grant extracted from a trust policy.
type FederatedTrust struct {
	ProviderARN string
	Issuer      string // e.g. oidc.eks.us-east-1.amazonaws.com/id/ABC
	// Conditions keyed by claim ("sub", "aud"), each with operator and values.
	Conditions map[string][]ClaimCondition
	// Audiences are the client IDs of the IAM OIDC provider: STS only
	// accepts tokens whose aud is one of them. nil when the provider is
	// unknown, which accepts any aud.
	Audiences []string
}

type ClaimCondition struct {
	Operator string // StringEquals, StringLike, ...
	Values   []string
}

// FederatedTrusts returns the Allow statements granting AssumeRoleWithWebIdentity.
func (p *TrustPolicy) FederatedTrusts() []FederatedTrust {
	var out []FederatedTrust
	for _, st := range p.Statement {
		if !strings.EqualFold(st.Effect, "Allow") || !hasWebIdentityAction(st.Action) {
			continue
		}
		for _, arn := range st.Principal.Federated {
			ft := FederatedTrust{
				ProviderARN: arn,
				Issuer:      issuerFromProviderARN(arn),
				Conditions:  map[string][]ClaimCondition{},
			}
			for op, kv := range st.Condition {
				for key, vals := range kv {
					claim, ok := claimFor(key, ft.Issuer)
					if !ok {
						continue
					}
					ft.Conditions[claim] = append(ft.Conditions[claim], ClaimCondition{Operator: op, Values: vals})
				}
			}
			out = append(out, ft)
		}
	}
	return out
}

func hasWebIdentityAction(actions StringOrSlice) bool {
	for _, a := range actions {
		if a == "sts:AssumeRoleWithWebIdentity" || a == "sts:*" || a == "*" {
			return true
		}
	}
	return false
}

// arn:aws:iam::123456789012:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/ABC
func issuerFromProviderARN(arn string) string {
	const marker = ":oidc-provider/"
	if i := strings.Index(arn, marker); i >= 0 {
		return arn[i+len(marker):]
	}
	return arn
}

// claimFor maps "issuer:sub" condition keys to the claim name.
func claimFor(key, issuer string) (string, bool) {
	prefix := issuer + ":"
	if !strings.HasPrefix(key, prefix) {
		return "", false
	}
	return strings.TrimPrefix(key, prefix), true
}

// Allows reports whether a token with the given sub and aud claims satisfies
// every condition on this trust. Unknown operators are treated conservatively
// as non-matching.
func (ft FederatedTrust) Allows(sub, aud string) bool {
	if !ft.AcceptsAudience(aud) {
		return false
	}
	claims := map[string]string{"sub": sub, "aud": aud}
	for claim, conds := range ft.Conditions {
		val, known := claims[claim]
		if !known {
			continue
		}
		for _, c := range conds {
			if !matchCondition(c, val) {
				return false
			}
		}
	}
	return true
}

// AcceptsAudience reports whether the provider accepts aud (always true when
// the provider is unknown).
func (ft FederatedTrust) AcceptsAudience(aud string) bool {
	return ft.Audiences == nil || slices.Contains(ft.Audiences, aud)
}

// Evaluate tests a token against every federated trust in the policy.
func Evaluate(role string, p *TrustPolicy, tok fed.Token) []fed.Access {
	return EvaluateTrusts(role, p.FederatedTrusts(), tok)
}

// EvaluateTrusts is Evaluate on already extracted trusts, for callers that
// evaluate many tokens against one policy.
func EvaluateTrusts(role string, trusts []FederatedTrust, tok fed.Token) []fed.Access {
	aud := tok.Aud
	if aud == "" {
		aud = fed.DefaultAudience[fed.AWS]
	}
	var out []fed.Access
	for _, ft := range trusts {
		if !fed.IssuerMatches(tok.Issuer, ft.Issuer) {
			continue
		}
		v := fed.Denied
		if ft.Allows(tok.Sub, aud) {
			v = fed.Allowed
		}
		out = append(out, fed.Access{Cloud: fed.AWS, Principal: role, Via: ft.Issuer, Verdict: v})
	}
	return out
}

func matchCondition(c ClaimCondition, val string) bool {
	op := strings.TrimPrefix(strings.TrimPrefix(c.Operator, "ForAnyValue:"), "ForAllValues:")
	for _, want := range c.Values {
		switch op {
		case "StringEquals":
			if val == want {
				return true
			}
		case "StringEqualsIgnoreCase":
			if strings.EqualFold(val, want) {
				return true
			}
		case "StringLike":
			if fed.Glob(want, val) {
				return true
			}
		}
	}
	return false
}
