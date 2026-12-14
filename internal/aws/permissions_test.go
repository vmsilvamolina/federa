package aws

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/vmsilvamolina/federa/internal/perm"
)

func TestRoleImpact(t *testing.T) {
	doc := func(s string) json.RawMessage { return json.RawMessage(s) }
	cases := []struct {
		name     string
		policies []PolicyDoc
		want     perm.Tier
		evidence string
	}{
		{"no policies", nil, perm.None, ""},
		{"admin", []PolicyDoc{{Name: "AdministratorAccess", ARN: "arn:aws:iam::aws:policy/AdministratorAccess",
			Document: doc(`{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`)}},
			perm.Admin, "AdministratorAccess: allows * on *"},
		{"power user is admin minus IAM, and can still assume roles", []PolicyDoc{{Name: "PowerUserAccess", ARN: "arn:aws:iam::aws:policy/PowerUserAccess",
			Document: doc(`{"Statement":[{"Effect":"Allow","NotAction":["iam:*","organizations:*","account:*"],"Resource":"*"}]}`)}},
			perm.Admin, "every action except iam:*"},
		{"pass role on any role", []PolicyDoc{{Name: "deploy", Document: doc(`{"Statement":{"Effect":"Allow","Action":["iam:PassRole","lambda:*"],"Resource":"*"}}`)}},
			perm.Privesc, "inline deploy: allows iam:PassRole on *"},
		{"iam wildcard action", []PolicyDoc{{Name: "x", Document: doc(`{"Statement":[{"Effect":"Allow","Action":"iam:Put*","Resource":"arn:aws:iam::1:role/*"}]}`)}},
			perm.Privesc, "iam:PutRolePolicy on arn:aws:iam::1:role/*"},
		{"secrets on all", []PolicyDoc{{Name: "read", Document: doc(`{"Statement":[{"Effect":"Allow","Action":"secretsmanager:Get*","Resource":"*"}]}`)}},
			perm.Data, "secretsmanager:GetSecretValue"},
		{"one bucket only is limited", []PolicyDoc{{Name: "b", Document: doc(`{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::bucket/key"}]}`)}},
			perm.Limited, "inline b"},
		{"every object of one bucket is limited", []PolicyDoc{{Name: "b", Document: doc(`{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::bucket/*"}]}`)}},
			perm.Limited, "inline b"},
		{"every bucket is data", []PolicyDoc{{Name: "b", Document: doc(`{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::*/*"}]}`)}},
			perm.Data, "s3:GetObject on arn:aws:s3:::*/*"},
		{"every secret in every region is data", []PolicyDoc{{Name: "s", Document: doc(`{"Statement":[{"Effect":"Allow","Action":"secretsmanager:GetSecretValue","Resource":"arn:aws:secretsmanager:*:1:secret:*"}]}`)}},
			perm.Data, "GetSecretValue"},
		{"a prefix of roles is limited", []PolicyDoc{{Name: "p", Document: doc(`{"Statement":[{"Effect":"Allow","Action":"iam:PassRole","Resource":"arn:aws:iam::1:role/app-*"}]}`)}},
			perm.Limited, "inline p"},
		{"unconditional deny wins", []PolicyDoc{{Name: "a", Document: doc(`{"Statement":[
			{"Effect":"Allow","Action":["iam:PassRole","kms:Decrypt"],"Resource":"*"},
			{"Effect":"Deny","Action":"iam:*","Resource":"*"}]}`)}},
			perm.Data, "kms:Decrypt"},
		{"url-encoded string document", []PolicyDoc{{Name: "enc",
			Document: doc(`"` + url.QueryEscape(`{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`) + `"`)}},
			perm.Admin, "allows * on *"},
		{"conditions are kept as evidence", []PolicyDoc{{Name: "c", Document: doc(`{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"*",
			"Condition":{"StringEquals":{"aws:ResourceTag/team":"x"}}}]}`)}},
			perm.Privesc, "(with conditions)"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			im := (&RolePermissions{Role: "r", Policies: c.policies}).Impact()
			if im.Tier != c.want {
				t.Fatalf("tier %s, want %s: %+v", im.Tier, c.want, im.Grants)
			}
			if !strings.Contains(im.Summary(), c.evidence) {
				t.Errorf("summary %q, want it to mention %q", im.Summary(), c.evidence)
			}
		})
	}
}

func TestParseRolePermissions(t *testing.T) {
	if _, err := ParseRolePermissions([]byte(`{"policies":[]}`)); err == nil {
		t.Error("a file without role must fail")
	}
	rp, err := ParseRolePermissions([]byte(`{"role":"r","policies":[{"name":"p","document":{"Statement":[]}}]}`))
	if err != nil || rp.Role != "r" || len(rp.Policies) != 1 {
		t.Errorf("got %+v, %v", rp, err)
	}
}
