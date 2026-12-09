package snapshot

import (
	"strings"
	"testing"

	"github.com/vmsilvamolina/federa/internal/aws"
	"github.com/vmsilvamolina/federa/internal/azure"
	"github.com/vmsilvamolina/federa/internal/fed"
)

const (
	issA = "oidc.eks.us-east-1.amazonaws.com/id/AAA"
	issB = "oidc.eks.us-east-1.amazonaws.com/id/BBB"
	issX = "oidc.eks.us-east-1.amazonaws.com/id/GONE"
)

func role(t *testing.T, name, issuer, op, sub string) AWSRole {
	t.Helper()
	doc := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow",
	  "Principal":{"Federated":"arn:aws:iam::1:oidc-provider/` + issuer + `"},
	  "Action":"sts:AssumeRoleWithWebIdentity",
	  "Condition":{"` + op + `":{"` + issuer + `:sub":"` + sub + `"},"StringEquals":{"` + issuer + `:aud":"sts.amazonaws.com"}}}]}`
	if op == "StringEquals" {
		doc = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow",
	  "Principal":{"Federated":"arn:aws:iam::1:oidc-provider/` + issuer + `"},
	  "Action":"sts:AssumeRoleWithWebIdentity",
	  "Condition":{"StringEquals":{"` + issuer + `:sub":"` + sub + `","` + issuer + `:aud":"sts.amazonaws.com"}}}]}`
	}
	p, err := aws.ParseTrustPolicy(doc)
	if err != nil {
		t.Fatal(err)
	}
	return AWSRole{Name: name, Policy: p}
}

func sa(ns, name, roleArn string) ServiceAccount {
	s := ServiceAccount{Namespace: ns, Name: name}
	if roleArn != "" {
		s.Annotations = map[string]string{"eks.amazonaws.com/role-arn": roleArn}
	}
	return s
}

func fixture(t *testing.T) *Snapshot {
	return &Snapshot{
		Clusters: []Cluster{
			{Name: "prod", Issuer: "https://" + issA, ServiceAccounts: []ServiceAccount{
				sa("payments", "api", "arn:aws:iam::1:role/s3"),
				sa("payments", "worker", "arn:aws:iam::1:role/s3"), // not trusted -> FED005
			}},
			{Name: "dev", Issuer: "https://" + issA, ServiceAccounts: []ServiceAccount{ // shared issuer -> FED004
				sa("payments", "api", ""),
			}},
			{Name: "staging", Issuer: "https://" + issB, ServiceAccounts: []ServiceAccount{
				sa("team-a", "app", ""),
			}},
		},
		AWS: []AWSRole{
			role(t, "s3", issA, "StringEquals", "system:serviceaccount:payments:api"),
			role(t, "wide", issB, "StringLike", "system:serviceaccount:*:*"),
			role(t, "orphan", issX, "StringEquals", "system:serviceaccount:x:y"), // FED008
		},
		PrincipalIDs: map[string]string{},
	}
}

func byID(fs []fed.Finding) map[string][]fed.Finding {
	m := map[string][]fed.Finding{}
	for _, f := range fs {
		m[f.ID] = append(m[f.ID], f)
	}
	return m
}

func TestGraphFindings(t *testing.T) {
	s := fixture(t)
	got := byID(s.GraphFindings(s.Graph(), GraphOptions{BlastRadius: 5}))

	if f := got[fed.FED004]; len(f) != 1 || f[0].Principal != "dev,prod" {
		t.Errorf("FED004: %+v", f)
	}
	if f := got[fed.FED005]; len(f) != 1 || !strings.Contains(f[0].Message, "prod/payments/worker") {
		t.Errorf("FED005: %+v", f)
	}
	// s3 is reachable from prod/payments/api and dev/payments/api (shared issuer):
	// two namespaces across clusters -> FED006. wide is reachable from one SA only.
	if f := got[fed.FED006]; len(f) != 1 || f[0].Principal != "s3" {
		t.Errorf("FED006: %+v", f)
	}
	if f := got[fed.FED008]; len(f) != 1 || f[0].Principal != "orphan" {
		t.Errorf("FED008: %+v", f)
	}
}

func TestBlastRadiusLimit(t *testing.T) {
	s := fixture(t)
	var sas []ServiceAccount
	for _, n := range []string{"a", "b", "c"} {
		sas = append(sas, sa("team-a", n, ""))
	}
	s.Clusters[2].ServiceAccounts = sas
	got := byID(s.GraphFindings(s.Graph(), GraphOptions{BlastRadius: 2}))
	found := false
	for _, f := range got[fed.FED006] {
		if f.Principal == "wide" {
			found = true
		}
	}
	if !found {
		t.Errorf("wide reachable from 3 SAs > limit 2 should be FED006: %+v", got[fed.FED006])
	}
}

func TestNoClustersNoGraphFindings(t *testing.T) {
	s := fixture(t)
	s.Clusters = nil
	if fs := s.GraphFindings(s.Graph(), GraphOptions{}); len(fs) != 0 {
		t.Errorf("without clusters there is nothing to compare: %+v", fs)
	}
}

func TestAnnotationViaManifest(t *testing.T) {
	s := fixture(t)
	s.Clusters = s.Clusters[:1]
	s.Clusters[0].ServiceAccounts = []ServiceAccount{{Namespace: "payments", Name: "api",
		Annotations: map[string]string{"azure.workload.identity/client-id": "cid-1"}}}
	s.Azure = []AzureIdentity{{Name: "kv"}} // no credentials -> trust does not accept SA
	s.PrincipalIDs = map[string]string{"cid-1": "azure:kv"}
	got := byID(s.GraphFindings(s.Graph(), GraphOptions{}))
	if f := got[fed.FED005]; len(f) != 1 || f[0].Cloud != fed.Azure {
		t.Errorf("Azure annotation resolved via manifest should be FED005: %+v", f)
	}
}

// An annotation pointing at a principal missing from an account that was
// collected is stale; one pointing at an account that wasn't is unknown.
func TestStaleAnnotation(t *testing.T) {
	s := fixture(t)
	s.PrincipalIDs = map[string]string{"arn:aws:iam::1:role/s3": "aws:s3"}
	s.Clusters[2].ServiceAccounts = []ServiceAccount{
		sa("team-a", "gone", "arn:aws:iam::1:role/deleted"),    // account 1 collected -> FED005
		sa("team-a", "other", "arn:aws:iam::9:role/elsewhere"), // account 9 not collected -> nothing
	}
	var stale []fed.Finding
	for _, f := range byID(s.GraphFindings(s.Graph(), GraphOptions{}))[fed.FED005] {
		if f.Resource != nil && f.Resource.Namespace == "team-a" {
			stale = append(stale, f)
		}
	}
	if len(stale) != 1 || stale[0].Resource.Name != "gone" || !strings.Contains(stale[0].Message, "AWS account 1") {
		t.Errorf("stale: %+v", stale)
	}
}

// Entra app registrations that federate with the tenant's own Entra ID (Azure
// AI Foundry agent identities) trust no cluster: no FED008 for them.
func TestNoOrphanForIdentityProviderIssuer(t *testing.T) {
	s := fixture(t)
	sub := "1ba2b8a2-838f-405d-aacc-aa452b6d91d8"
	s.Azure = []AzureIdentity{{Name: "app-agent-blueprint", Credentials: []azure.Credential{
		{Name: "mi", Issuer: "https://login.microsoftonline.com/8d7bb5f4-f937-4813-9927-5a424e8028ea/v2.0", Subject: &sub, Audiences: []string{"api://AzureADTokenExchange"}},
	}}}
	for _, f := range byID(s.GraphFindings(s.Graph(), GraphOptions{BlastRadius: 5}))[fed.FED008] {
		if f.Principal == "app-agent-blueprint" {
			t.Errorf("Entra ID issuer reported as orphan: %+v", f)
		}
	}
}
