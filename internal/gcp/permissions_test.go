package gcp

import (
	"strings"
	"testing"

	"github.com/vmsilvamolina/federa/internal/perm"
)

func TestServiceAccountImpact(t *testing.T) {
	const sa = "ci@acme.iam.gserviceaccount.com"
	projects := []ProjectPermissions{
		{Project: "acme", Policy: Policy{Bindings: []Binding{
			{Role: "roles/viewer", Members: []string{"serviceAccount:" + sa, "user:a@acme.com"}},
			{Role: "roles/secretmanager.secretAccessor", Members: []string{"serviceAccount:" + sa}},
			{Role: "projects/acme/roles/deployer", Members: []string{"serviceAccount:" + sa}},
		}}, CustomRoles: map[string][]string{"projects/acme/roles/deployer": {"run.services.create", "iam.serviceAccounts.actAs"}}},
		{Project: "shared", Policy: Policy{Bindings: []Binding{
			{Role: "roles/owner", Members: []string{"serviceAccount:other@x.iam.gserviceaccount.com"}},
			{Role: "roles/editor", Members: []string{"serviceAccount:CI@acme.iam.gserviceaccount.com"},
				Condition: &Condition{Title: "until 2027"}},
		}}},
	}
	im, ok := ServiceAccountImpact(sa, projects)
	if !ok || im.Tier != perm.Admin {
		t.Fatalf("editor makes it admin: %+v", im)
	}
	if !strings.Contains(im.Summary(), "roles/editor on project shared (conditional: until 2027)") {
		t.Errorf("summary: %q", im.Summary())
	}
	var privesc, data bool
	for _, g := range im.Grants {
		privesc = privesc || g.Tier == perm.Privesc && strings.HasSuffix(g.What, "iam.serviceAccounts.actAs")
		data = data || g.Tier == perm.Data && strings.Contains(g.What, "secretAccessor")
	}
	if !privesc || !data {
		t.Errorf("custom role and predefined grants: %+v", im.Grants)
	}

	if im, ok := ServiceAccountImpact("nobody@x.iam.gserviceaccount.com", projects); !ok || im.Tier != perm.None {
		t.Errorf("no bindings: %+v", im)
	}
	if _, ok := ServiceAccountImpact(sa, nil); ok {
		t.Error("no projects collected: impact unknown")
	}
}
