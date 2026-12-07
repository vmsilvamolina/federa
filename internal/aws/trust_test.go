package aws

import (
	"net/url"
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
