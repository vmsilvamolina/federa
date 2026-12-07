package gcp

import (
	"testing"

	"github.com/vmsilvamolina/federa/internal/fed"
)

const base = "iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/"

func policyWith(members ...string) *Policy {
	return &Policy{Bindings: []Binding{{Role: "roles/iam.workloadIdentityUser", Members: members}}}
}

func eksProvider(cond string) Provider {
	p := Provider{
		Name:               "projects/123/locations/global/workloadIdentityPools/eks/providers/prod",
		AttributeMapping:   map[string]string{"google.subject": "assertion.sub"},
		AttributeCondition: cond,
	}
	p.OIDC = &struct {
		IssuerURI        string   `json:"issuerUri"`
		AllowedAudiences []string `json:"allowedAudiences"`
	}{IssuerURI: "https://oidc.eks.us-east-1.amazonaws.com/id/ABC"}
	return p
}

func findingIDs(fs []fed.Finding) map[string]bool {
	m := map[string]bool{}
	for _, f := range fs {
		m[f.ID] = true
	}
	return m
}

func TestParseMember(t *testing.T) {
	cases := map[string]MemberKind{
		"serviceAccount:proj.svc.id.goog[payments/api]":                  MemberGKESA,
		"principal://" + base + "eks/subject/system:serviceaccount:a:b":  MemberPrincipal,
		"principalSet://" + base + "eks/*":                               MemberPoolAll,
		"principalSet://" + base + "proj.svc.id.goog/namespace/payments": MemberNamespace,
		"principalSet://" + base + "gh/attribute.repository/org/repo":    MemberAttribute,
		"user:alice@example.com":                                         MemberOther,
	}
	for raw, want := range cases {
		if got := ParseMember(raw).Kind; got != want {
			t.Errorf("%s: kind %d want %d", raw, got, want)
		}
	}
	if m := ParseMember("principalSet://" + base + "gh/attribute.repository/org/repo"); m.Value != "attribute.repository/org/repo" {
		t.Errorf("attribute value %q", m.Value)
	}
}

func TestAnalyze(t *testing.T) {
	got := findingIDs(AnalyzePolicy("sa", policyWith("principalSet://"+base+"eks/*"), []Provider{eksProvider("")}))
	if !got[fed.FED001] {
		t.Errorf("pool-wide + no condition should be FED001, got %v", got)
	}

	got = findingIDs(AnalyzePolicy("sa", policyWith("principalSet://"+base+"proj.svc.id.goog/namespace/payments"), nil))
	if !got[fed.FED002] {
		t.Errorf("namespace-wide should be FED002, got %v", got)
	}

	got = findingIDs(AnalyzePolicy("sa", policyWith("serviceAccount:proj.svc.id.goog[payments/api]"), nil))
	if len(got) != 0 {
		t.Errorf("exact KSA binding should be clean, got %v", got)
	}

	gh := eksProvider("")
	gh.OIDC.IssuerURI = "https://token.actions.githubusercontent.com"
	gh.OIDC.AllowedAudiences = []string{"sts.amazonaws.com"}
	got = findingIDs(AnalyzeProviders([]Provider{gh}))
	if !got[fed.FED001] || !got[fed.FED007] {
		t.Errorf("GitHub provider w/o condition + AWS audience: want FED001+FED007, got %v", got)
	}
}

func TestEvaluate(t *testing.T) {
	gke := policyWith("serviceAccount:proj.svc.id.goog[payments/api]")
	if v := Evaluate("sa", gke, nil, fed.Token{Sub: "system:serviceaccount:payments:api"})[0].Verdict; v != fed.Allowed {
		t.Errorf("GKE exact: %s", v)
	}
	if v := Evaluate("sa", gke, nil, fed.Token{Sub: "system:serviceaccount:default:api"})[0].Verdict; v != fed.Denied {
		t.Errorf("GKE other ns: %s", v)
	}

	ext := policyWith("principal://" + base + "eks/subject/system:serviceaccount:payments:api")
	provs := []Provider{eksProvider("")}
	tok := fed.Token{Issuer: "oidc.eks.us-east-1.amazonaws.com/id/ABC", Sub: "system:serviceaccount:payments:api"}
	if v := Evaluate("sa", ext, provs, tok)[0].Verdict; v != fed.Allowed {
		t.Errorf("external exact: %s", v)
	}
	tok.Issuer = "https://other.example"
	if v := Evaluate("sa", ext, provs, tok)[0].Verdict; v != fed.Denied {
		t.Errorf("wrong issuer: %s", v)
	}

	pool := policyWith("principalSet://" + base + "eks/*")
	tok.Issuer = ""
	if v := Evaluate("sa", pool, []Provider{eksProvider("assertion.sub.startsWith('system:serviceaccount:payments:')")}, tok)[0].Verdict; v != fed.Conditional {
		t.Errorf("pool with CEL condition: %s", v)
	}
}

func TestAudience(t *testing.T) {
	ext := policyWith("principal://" + base + "eks/subject/system:serviceaccount:payments:api")
	p := eksProvider("")
	tok := fed.Token{Sub: "system:serviceaccount:payments:api"}
	if v := Evaluate("sa", ext, []Provider{p}, tok)[0].Verdict; v != fed.Allowed {
		t.Errorf("default aud, no allowedAudiences: %s", v)
	}
	p.OIDC.AllowedAudiences = []string{"sts.amazonaws.com"}
	if v := Evaluate("sa", ext, []Provider{p}, tok)[0].Verdict; v != fed.Denied {
		t.Errorf("default aud not in allowedAudiences: %s", v)
	}
	tok.Aud = "sts.amazonaws.com"
	if v := Evaluate("sa", ext, []Provider{p}, tok)[0].Verdict; v != fed.Allowed {
		t.Errorf("AWS aud replayed to GCP: %s", v)
	}
}

func TestGKEPoolOnlyTrustsGKEClustersOfProject(t *testing.T) {
	p := policyWith("serviceAccount:proj.svc.id.goog[payments/api]")
	sub := "system:serviceaccount:payments:api"
	gke := "https://container.googleapis.com/v1/projects/proj/locations/us-central1/clusters/prod"
	if v := Evaluate("sa", p, nil, fed.Token{Issuer: gke, Sub: sub})[0].Verdict; v != fed.Allowed {
		t.Errorf("GKE cluster in project: %s", v)
	}
	for _, iss := range []string{
		"https://oidc.eks.us-east-1.amazonaws.com/id/ABC",
		"https://container.googleapis.com/v1/projects/other/locations/us-central1/clusters/prod",
	} {
		if v := Evaluate("sa", p, nil, fed.Token{Issuer: iss, Sub: sub})[0].Verdict; v != fed.Denied {
			t.Errorf("%s must not match GKE pool of proj: %s", iss, v)
		}
	}
}
