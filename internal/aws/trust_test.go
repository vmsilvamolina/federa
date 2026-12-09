package aws

import (
	"net/url"
	"strings"
	"testing"

	"github.com/vmsilvamolina/federa/internal/fed"
)

const issuer = "oidc.eks.us-east-1.amazonaws.com/id/ABC"

func policy(cond string) string {
	return `{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/` + issuer + `"},
    "Action": "sts:AssumeRoleWithWebIdentity"` + cond + `
  }]
}`
}

func ids(fs []fed.Finding) map[string]bool {
	m := map[string]bool{}
	for _, f := range fs {
		m[f.ID] = true
	}
	return m
}

func TestAnalyze(t *testing.T) {
	tests := []struct {
		name string
		cond string
		want []string
		not  []string
	}{
		{
			name: "no conditions",
			cond: ``,
			want: []string{"FED001", "FED003"},
		},
		{
			name: "tight",
			cond: `, "Condition": {"StringEquals": {
				"` + issuer + `:sub": "system:serviceaccount:payments:api",
				"` + issuer + `:aud": "sts.amazonaws.com"}}`,
			not: []string{"FED001", "FED002", "FED003"},
		},
		{
			name: "wildcard namespace",
			cond: `, "Condition": {
				"StringLike": {"` + issuer + `:sub": "system:serviceaccount:*:*"},
				"StringEquals": {"` + issuer + `:aud": "sts.amazonaws.com"}}`,
			want: []string{"FED002"},
			not:  []string{"FED001", "FED003"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, err := ParseTrustPolicy(policy(tc.cond))
			if err != nil {
				t.Fatal(err)
			}
			got := ids(Analyze("arn:aws:iam::111122223333:role/r", p))
			for _, w := range tc.want {
				if !got[w] {
					t.Errorf("missing %s, got %v", w, got)
				}
			}
			for _, n := range tc.not {
				if got[n] {
					t.Errorf("unexpected %s", n)
				}
			}
		})
	}
}

func TestAllows(t *testing.T) {
	p, err := ParseTrustPolicy(policy(`, "Condition": {
		"StringLike": {"` + issuer + `:sub": "system:serviceaccount:payments:*"},
		"StringEquals": {"` + issuer + `:aud": "sts.amazonaws.com"}}`))
	if err != nil {
		t.Fatal(err)
	}
	ft := p.FederatedTrusts()[0]
	cases := []struct {
		sub, aud string
		want     bool
	}{
		{"system:serviceaccount:payments:api", "sts.amazonaws.com", true},
		{"system:serviceaccount:payments:worker", "sts.amazonaws.com", true},
		{"system:serviceaccount:default:api", "sts.amazonaws.com", false},
		{"system:serviceaccount:payments:api", "other", false},
	}
	for _, c := range cases {
		if got := ft.Allows(c.sub, c.aud); got != c.want {
			t.Errorf("Allows(%q,%q)=%v want %v", c.sub, c.aud, got, c.want)
		}
	}
}

func TestGlobSlash(t *testing.T) {
	if !fed.Glob("spiffe://prod.example/ns/*", "spiffe://prod.example/ns/payments/sa/api") {
		t.Error("IAM '*' must match across '/'")
	}
}

func TestURLEncoded(t *testing.T) {
	enc := url.QueryEscape(policy(""))
	p, err := ParseTrustPolicy(enc)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.FederatedTrusts()) != 1 {
		t.Fatal("expected one federated trust")
	}
}

func TestProviderAudiences(t *testing.T) {
	const prov = "arn:aws:iam::1:oidc-provider/issuer.example/kind"
	noAud := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"` + prov + `"},
		"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"issuer.example/kind:sub":"system:serviceaccount:*"}}}]}`
	azAud := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"` + prov + `"},
		"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"issuer.example/kind:sub":"system:serviceaccount:a:b",
		"issuer.example/kind:aud":"api://AzureADTokenExchange"}}}]}`
	ids := func(fs []fed.Finding) []string {
		var out []string
		for _, f := range fs {
			out = append(out, f.ID)
		}
		return out
	}
	allowed := func(trusts []FederatedTrust, sub, aud string) bool {
		for _, a := range EvaluateTrusts("r", trusts, fed.Token{Issuer: "https://issuer.example/kind", Sub: sub, Aud: aud}) {
			if a.Verdict == fed.Allowed {
				return true
			}
		}
		return false
	}

	cases := []struct {
		name, policy string
		clientIDs    []string // nil: provider not collected
		findings     []string
		stsOK, azOK  bool
	}{
		{"unknown provider accepts any aud", noAud, nil, []string{fed.FED002, fed.FED003}, true, true},
		{"provider limited to sts", noAud, []string{"sts.amazonaws.com"}, []string{fed.FED002}, true, false},
		{"provider also accepts Azure's audience", noAud, []string{"sts.amazonaws.com", "api://AzureADTokenExchange"},
			[]string{fed.FED002, fed.FED003, fed.FED007}, true, true},
		{"aud condition outside the provider list is unreachable", azAud, []string{"sts.amazonaws.com"}, nil, false, false},
		{"aud condition inside the provider list", azAud, []string{"sts.amazonaws.com", "api://AzureADTokenExchange"},
			[]string{fed.FED007}, false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, err := ParseTrustPolicy(c.policy)
			if err != nil {
				t.Fatal(err)
			}
			byARN := map[string][]string{}
			if c.clientIDs != nil {
				byARN[prov] = c.clientIDs
			}
			trusts := WithProviders(p.FederatedTrusts(), byARN)
			if got := ids(AnalyzeTrusts("r", trusts)); strings.Join(got, ",") != strings.Join(c.findings, ",") {
				t.Errorf("findings: got %v want %v", got, c.findings)
			}
			sub := "system:serviceaccount:a:b"
			if got := allowed(trusts, sub, "sts.amazonaws.com"); got != c.stsOK {
				t.Errorf("aud sts.amazonaws.com: allowed=%v want %v", got, c.stsOK)
			}
			if got := allowed(trusts, sub, "api://AzureADTokenExchange"); got != c.azOK {
				t.Errorf("aud api://AzureADTokenExchange: allowed=%v want %v", got, c.azOK)
			}
		})
	}
}

func TestParseProvider(t *testing.T) {
	p, err := ParseProvider([]byte(`{"Arn":"arn:aws:iam::1:oidc-provider/x","Url":"x","ClientIDList":[]}`))
	if err != nil || p.ClientIDList == nil || len(p.ClientIDList) != 0 {
		t.Fatalf("empty client list must stay known (rejects every aud): %+v %v", p, err)
	}
	if _, err := ParseProvider([]byte(`{"Url":"x"}`)); err == nil {
		t.Error("provider without Arn accepted")
	}
}
