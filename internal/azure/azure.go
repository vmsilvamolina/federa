// Package azure analyzes Entra ID federated identity credentials (managed
// identities and app registrations) for federation risks.
//
// Inputs (offline):
//
//	az identity federated-credential list --identity-name ID -g RG -o json
//	az ad app federated-credential list --id APP_ID -o json
//	GET /applications/{id}/federatedIdentityCredentials  (Graph, {"value":[...]})
package azure

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/vmsilvamolina/federa/internal/fed"
)

type Credential struct {
	Name                     string      `json:"name"`
	Issuer                   string      `json:"issuer"`
	Subject                  *string     `json:"subject"`
	Audiences                []string    `json:"audiences"`
	ClaimsMatchingExpression *Expression `json:"claimsMatchingExpression,omitempty"`
}

// Expression is a flexible federated identity credential expression, e.g.
// claims['sub'] matches 'repo:contoso/*' and claims['job_workflow_ref'] eq '...'
type Expression struct {
	Value           string `json:"value"`
	LanguageVersion int    `json:"languageVersion"`
}

// ParseCredentials accepts a list, a Graph {"value":[...]} envelope or a single object.
func ParseCredentials(b []byte) ([]Credential, error) {
	var many []Credential
	if err := json.Unmarshal(b, &many); err == nil {
		return many, nil
	}
	var env struct {
		Value []Credential `json:"value"`
	}
	if err := json.Unmarshal(b, &env); err == nil && env.Value != nil {
		return env.Value, nil
	}
	var one Credential
	if err := json.Unmarshal(b, &one); err != nil {
		return nil, fmt.Errorf("parse federated credentials: %w", err)
	}
	return []Credential{one}, nil
}

// Clause is one "claims['X'] op 'Y'" term of an expression.
type Clause struct {
	Claim, Op, Value string
}

var clauseRe = regexp.MustCompile(`^claims\['([^']+)'\]\s+(matches|eq)\s+'([^']*)'$`)
var andRe = regexp.MustCompile(`(?i)\s+and\s+`)

// ParseExpression parses the supported subset (clauses joined by "and").
// ok=false means the expression uses syntax federa does not understand.
func ParseExpression(expr string) (clauses []Clause, ok bool) {
	for _, part := range andRe.Split(strings.TrimSpace(expr), -1) {
		m := clauseRe.FindStringSubmatch(strings.TrimSpace(part))
		if m == nil {
			return nil, false
		}
		clauses = append(clauses, Clause{Claim: m[1], Op: m[2], Value: m[3]})
	}
	return clauses, len(clauses) > 0
}

func (c Clause) match(v string) bool {
	if c.Op == "eq" {
		return v == c.Value
	}
	return fed.Glob(c.Value, v)
}

// Analyze runs the federation checks on the credentials of one identity.
func Analyze(identity string, creds []Credential) []fed.Finding {
	var out []fed.Finding
	for _, c := range creds {
		add := func(id string, sev fed.Severity, msg string) {
			out = append(out, fed.Finding{ID: id, Severity: sev, Cloud: fed.Azure, Principal: identity, Issuer: c.Issuer, Message: msg})
		}

		if c.ClaimsMatchingExpression != nil {
			clauses, ok := ParseExpression(c.ClaimsMatchingExpression.Value)
			if !ok {
				add(fed.FED002, fed.SevMedium, fmt.Sprintf("credential %s: expression not understood, review manually: %s", c.Name, c.ClaimsMatchingExpression.Value))
			} else {
				hasSub := false
				for _, cl := range clauses {
					if cl.Claim != "sub" {
						continue
					}
					hasSub = true
					if cl.Op == "matches" && fed.HasWildcard(cl.Value) {
						add(fed.FED002, fed.SevHigh, fmt.Sprintf("credential %s: wildcard subject %q (%s)", c.Name, cl.Value, fed.DescribeSubjectPattern(cl.Value)))
					}
				}
				if !hasSub {
					add(fed.FED001, fed.SevCritical, fmt.Sprintf("credential %s: expression does not constrain 'sub': any identity from the issuer matching the other claims can sign in", c.Name))
				}
			}
		}

		for _, a := range c.Audiences {
			if owner, ok := fed.ForeignAudience(fed.Azure, a); ok {
				add(fed.FED007, fed.SevMedium, fmt.Sprintf("credential %s accepts audience %q, which belongs to %s: tokens minted for %s can be replayed here", c.Name, a, owner, owner))
			}
		}
	}
	return out
}

// Evaluate tests a token against each credential of the identity.
func Evaluate(identity string, creds []Credential, tok fed.Token) []fed.Access {
	aud := tok.Aud
	if aud == "" {
		aud = fed.DefaultAudience[fed.Azure]
	}
	var out []fed.Access
	for _, c := range creds {
		if !fed.IssuerMatches(tok.Issuer, c.Issuer) {
			continue
		}
		acc := fed.Access{Cloud: fed.Azure, Principal: identity, Via: c.Name + " (" + c.Issuer + ")", Verdict: fed.Denied}
		if !contains(c.Audiences, aud) {
			out = append(out, acc)
			continue
		}
		switch {
		case c.ClaimsMatchingExpression != nil:
			clauses, ok := ParseExpression(c.ClaimsMatchingExpression.Value)
			if !ok {
				acc.Verdict = fed.Conditional
				acc.Note = "expression not understood"
				break
			}
			acc.Verdict = fed.Allowed
			var other []string
			for _, cl := range clauses {
				if cl.Claim == "sub" {
					if !cl.match(tok.Sub) {
						acc.Verdict = fed.Denied
					}
				} else {
					other = append(other, cl.Claim)
				}
			}
			if acc.Verdict == fed.Allowed && len(other) > 0 {
				acc.Verdict = fed.Conditional
				acc.Note = "also requires claims: " + strings.Join(other, ", ")
			}
		case c.Subject != nil && *c.Subject == tok.Sub:
			acc.Verdict = fed.Allowed
		}
		out = append(out, acc)
	}
	return out
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}
