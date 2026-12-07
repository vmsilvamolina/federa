package azure

import (
	"strings"
	"testing"

	"github.com/vmsilvamolina/federa/internal/fed"
)

const eksIssuer = "https://oidc.eks.us-east-1.amazonaws.com/id/ABC"

func ptr(s string) *string { return &s }

func TestParseCredentialsShapes(t *testing.T) {
	for _, in := range []string{
		`[{"name":"a","issuer":"i","subject":"s","audiences":["x"]}]`,
		`{"value":[{"name":"a","issuer":"i","subject":"s","audiences":["x"]}]}`,
		`{"name":"a","issuer":"i","subject":"s","audiences":["x"]}`,
	} {
		cs, err := ParseCredentials([]byte(in))
		if err != nil || len(cs) != 1 || cs[0].Name != "a" {
			t.Errorf("%s: %v %v", in, cs, err)
		}
	}
}

func TestParseExpression(t *testing.T) {
	cl, ok := ParseExpression(`claims['sub'] matches 'repo:org/*' and claims['job_workflow_ref'] eq 'org/wf@main'`)
	if !ok || len(cl) != 2 || cl[0].Claim != "sub" || cl[1].Op != "eq" {
		t.Fatalf("got %v %v", cl, ok)
	}
	if _, ok := ParseExpression(`claims['sub'] startsWith 'x'`); ok {
		t.Error("unsupported operator must not parse")
	}
}

func TestAnalyze(t *testing.T) {
	creds := []Credential{
		{Name: "exact", Issuer: eksIssuer, Subject: ptr("system:serviceaccount:payments:api"), Audiences: []string{"api://AzureADTokenExchange"}},
		{Name: "wild", Issuer: "https://token.actions.githubusercontent.com", Audiences: []string{"api://AzureADTokenExchange"},
			ClaimsMatchingExpression: &Expression{Value: `claims['sub'] matches 'repo:org/*'`}},
		{Name: "nosub", Issuer: eksIssuer, Audiences: []string{"api://AzureADTokenExchange"},
			ClaimsMatchingExpression: &Expression{Value: `claims['repository_owner'] eq 'org'`}},
		{Name: "aws-aud", Issuer: eksIssuer, Subject: ptr("system:serviceaccount:x:y"), Audiences: []string{"sts.amazonaws.com"}},
	}
	byCred := map[string]string{}
	for _, f := range Analyze("mi", creds) {
		for _, c := range creds {
			p := "credential " + c.Name
			if strings.HasPrefix(f.Message, p+":") || strings.HasPrefix(f.Message, p+" ") {
				byCred[c.Name] += f.ID
			}
		}
	}
	want := map[string]string{"wild": fed.FED002, "nosub": fed.FED001, "aws-aud": fed.FED007}
	for name, id := range want {
		if byCred[name] != id {
			t.Errorf("%s: got %q want %q", name, byCred[name], id)
		}
	}
	if byCred["exact"] != "" {
		t.Errorf("exact should be clean, got %q", byCred["exact"])
	}
}

func TestEvaluate(t *testing.T) {
	creds := []Credential{
		{Name: "exact", Issuer: eksIssuer, Subject: ptr("system:serviceaccount:payments:api"), Audiences: []string{"api://AzureADTokenExchange"}},
	}
	tok := fed.Token{Issuer: "oidc.eks.us-east-1.amazonaws.com/id/ABC", Sub: "system:serviceaccount:payments:api"}
	if v := Evaluate("mi", creds, tok)[0].Verdict; v != fed.Allowed {
		t.Errorf("exact: %s", v)
	}
	tok.Aud = "sts.amazonaws.com"
	if v := Evaluate("mi", creds, tok)[0].Verdict; v != fed.Denied {
		t.Errorf("wrong aud: %s", v)
	}

	gh := []Credential{{Name: "gh", Issuer: "https://token.actions.githubusercontent.com", Audiences: []string{"api://AzureADTokenExchange"},
		ClaimsMatchingExpression: &Expression{Value: `claims['sub'] matches 'repo:org/*' and claims['job_workflow_ref'] eq 'org/wf@main'`}}}
	if v := Evaluate("mi", gh, fed.Token{Sub: "repo:org/app:ref:refs/heads/main"})[0].Verdict; v != fed.Conditional {
		t.Errorf("extra claims should be conditional: %s", v)
	}
	if v := Evaluate("mi", gh, fed.Token{Sub: "repo:evil/app:ref:refs/heads/main"})[0].Verdict; v != fed.Denied {
		t.Errorf("other org: %s", v)
	}
}
