package azure

import (
	"strings"
	"testing"

	"github.com/vmsilvamolina/federa/internal/perm"
)

func TestPrincipalImpact(t *testing.T) {
	subs := []SubscriptionPermissions{{
		Subscription: "s1",
		Assignments: []RoleAssignment{
			{PrincipalID: "oid-1", RoleDefinitionName: "Reader", Scope: "/subscriptions/s1"},
			{PrincipalID: "oid-1", RoleDefinitionName: "Storage Blob Data Reader", Scope: "/subscriptions/s1/resourceGroups/data"},
			{PrincipalID: "OID-2", RoleDefinitionName: "Owner", Scope: "/subscriptions/s1/resourceGroups/app"},
			{PrincipalID: "oid-3", RoleDefinitionName: "Identity Editor", RoleDefinitionID: "/subscriptions/s1/providers/Microsoft.Authorization/roleDefinitions/abc", Scope: "/subscriptions/s1"},
			{PrincipalID: "oid-4", RoleDefinitionName: "Everything But Auth", RoleDefinitionID: "/subscriptions/s1/providers/Microsoft.Authorization/roleDefinitions/def", Scope: "/subscriptions/s1"},
		},
		CustomRoles: []RoleDefinition{
			{Name: "abc", RoleName: "Identity Editor", Permissions: []RolePermission{{Actions: []string{"Microsoft.ManagedIdentity/userAssignedIdentities/*"}}}},
			{Name: "def", RoleName: "Everything But Auth", Permissions: []RolePermission{{Actions: []string{"*"}, NotActions: []string{"Microsoft.Authorization/*"}}}},
		},
	}}
	cases := []struct {
		oid      string
		want     perm.Tier
		evidence string
	}{
		{"oid-1", perm.Data, "Storage Blob Data Reader on resource group data"},
		{"oid-2", perm.Admin, "Owner on resource group app"},
		{"oid-3", perm.Privesc, "federatedIdentityCredentials/write"},
		{"oid-4", perm.Admin, "Everything But Auth on subscription s1: allows *"},
		{"oid-5", perm.None, ""},
	}
	for _, c := range cases {
		im, ok := PrincipalImpact(c.oid, subs)
		if !ok || im.Tier != c.want || !strings.Contains(im.Summary(), c.evidence) {
			t.Errorf("%s: got %s %q, want %s mentioning %q", c.oid, im.Tier, im.Summary(), c.want, c.evidence)
		}
	}
	// NotActions excludes role assignment writes.
	im, _ := PrincipalImpact("oid-4", subs)
	for _, g := range im.Grants {
		if strings.Contains(g.What, "roleAssignments/write") {
			t.Errorf("notActions ignored: %+v", g)
		}
	}
	if _, ok := PrincipalImpact("oid-1", nil); ok {
		t.Error("no subscriptions collected: impact unknown")
	}
	if _, ok := PrincipalImpact("", subs); ok {
		t.Error("no object ID: impact unknown")
	}
}

func TestShortScope(t *testing.T) {
	for in, want := range map[string]string{
		"/": "root",
		"/providers/Microsoft.Management/managementGroups/corp": "management group corp",
		"/subscriptions/s1":                   "subscription s1",
		"/subscriptions/s1/resourceGroups/rg": "resource group rg",
		"/subscriptions/s1/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv":                              "vaults/kv (resource group rg)",
		"/subscriptions/s1/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/sa/blobServices/default": "blobServices/default (resource group rg)",
		"/subscriptions/s1/resourceGroups/rg/providers/Microsoft.Storage":                                         "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.Storage",
		"weird": "weird",
	} {
		if got := ShortScope(in); got != want {
			t.Errorf("ShortScope(%q) = %q, want %q", in, got, want)
		}
	}
}
