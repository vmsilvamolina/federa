package gcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/vmsilvamolina/federa/internal/perm"
)

// ProjectPermissions is a project's IAM policy plus the permissions of the
// custom roles it binds, as `federa collect` saves it to
// gcp/permissions/<project>.json.
type ProjectPermissions struct {
	Project string `json:"project"`
	Policy  Policy `json:"policy"`
	// CustomRoles maps a custom role name (projects/P/roles/R,
	// organizations/O/roles/R) to its includedPermissions.
	CustomRoles map[string][]string `json:"customRoles,omitempty"`
}

// ParseProjectPermissions parses one gcp/permissions file.
func ParseProjectPermissions(b []byte) (*ProjectPermissions, error) {
	var pp ProjectPermissions
	if err := json.Unmarshal(b, &pp); err != nil {
		return nil, fmt.Errorf("parse project permissions: %w", err)
	}
	if pp.Project == "" {
		return nil, errors.New("parse project permissions: no project")
	}
	return &pp, nil
}

// CustomRoleNames returns the custom roles bound in a policy.
func (p *Policy) CustomRoleNames() []string {
	var out []string
	seen := map[string]bool{}
	for _, b := range p.Bindings {
		if !strings.HasPrefix(b.Role, "roles/") && !seen[b.Role] {
			seen[b.Role] = true
			out = append(out, b.Role)
		}
	}
	return out
}

// Predefined roles by tier. Other predefined roles are Limited.
var roleTiers = map[string]perm.Tier{
	"roles/owner":  perm.Admin,
	"roles/editor": perm.Admin,

	"roles/resourcemanager.projectIamAdmin": perm.Privesc,
	"roles/iam.securityAdmin":               perm.Privesc,
	"roles/iam.serviceAccountAdmin":         perm.Privesc,
	"roles/iam.serviceAccountKeyAdmin":      perm.Privesc,
	"roles/iam.serviceAccountTokenCreator":  perm.Privesc,
	"roles/iam.serviceAccountUser":          perm.Privesc,
	"roles/iam.workloadIdentityPoolAdmin":   perm.Privesc,
	"roles/iam.roleAdmin":                   perm.Privesc,

	"roles/secretmanager.admin":                  perm.Data,
	"roles/secretmanager.secretAccessor":         perm.Data,
	"roles/cloudkms.admin":                       perm.Data,
	"roles/cloudkms.cryptoKeyDecrypter":          perm.Data,
	"roles/cloudkms.cryptoKeyEncrypterDecrypter": perm.Data,
	"roles/storage.admin":                        perm.Data,
	"roles/storage.objectAdmin":                  perm.Data,
	"roles/storage.objectViewer":                 perm.Data,
	"roles/bigquery.admin":                       perm.Data,
	"roles/bigquery.dataOwner":                   perm.Data,
	"roles/bigquery.dataEditor":                  perm.Data,
	"roles/bigquery.dataViewer":                  perm.Data,
}

// Permissions that classify custom roles.
var permTiers = map[string]perm.Tier{
	"resourcemanager.projects.setIamPolicy":    perm.Privesc,
	"iam.serviceAccounts.setIamPolicy":         perm.Privesc,
	"iam.serviceAccounts.getAccessToken":       perm.Privesc,
	"iam.serviceAccounts.actAs":                perm.Privesc,
	"iam.serviceAccounts.signJwt":              perm.Privesc,
	"iam.serviceAccounts.signBlob":             perm.Privesc,
	"iam.serviceAccounts.implicitDelegation":   perm.Privesc,
	"iam.serviceAccountKeys.create":            perm.Privesc,
	"iam.roles.update":                         perm.Privesc,
	"iam.workloadIdentityPoolProviders.create": perm.Privesc,
	"iam.workloadIdentityPoolProviders.update": perm.Privesc,
	"secretmanager.versions.access":            perm.Data,
	"cloudkms.cryptoKeyVersions.useToDecrypt":  perm.Data,
	"storage.objects.get":                      perm.Data,
	"bigquery.tables.getData":                  perm.Data,
}

// ServiceAccountImpact classifies the project roles granted to a service
// account (by email) in the collected projects. Roles inherited from
// folders and the organization, and grants on single resources, are not
// seen. ok is false when no project policy was collected.
func ServiceAccountImpact(email string, projects []ProjectPermissions) (im perm.Impact, ok bool) {
	if len(projects) == 0 {
		return perm.Impact{}, false
	}
	member := strings.ToLower("serviceAccount:" + email)
	var grants []perm.Grant
	for _, pp := range projects {
		for _, b := range pp.Policy.Bindings {
			if !hasMember(b.Members, member) {
				continue
			}
			where := b.Role + " on project " + pp.Project
			if b.Condition != nil {
				where += " (conditional: " + condTitle(b.Condition) + ")"
			}
			grants = append(grants, roleGrants(b.Role, where, pp.CustomRoles)...)
		}
	}
	return perm.Summarize(grants), true
}

func hasMember(members []string, member string) bool {
	for _, m := range members {
		if strings.ToLower(m) == member {
			return true
		}
	}
	return false
}

func condTitle(c *Condition) string {
	if c.Title != "" {
		return c.Title
	}
	return c.Expression
}

func roleGrants(role, where string, custom map[string][]string) []perm.Grant {
	if t, ok := roleTiers[role]; ok {
		return []perm.Grant{{Tier: t, What: where}}
	}
	perms, ok := custom[role]
	if !ok {
		return []perm.Grant{{Tier: perm.Limited, What: where}}
	}
	out := []perm.Grant{{Tier: perm.Limited, What: where}}
	for _, p := range perms {
		if t, ok := permTiers[p]; ok {
			out = append(out, perm.Grant{Tier: t, What: where + ": " + p})
		}
	}
	return out
}
