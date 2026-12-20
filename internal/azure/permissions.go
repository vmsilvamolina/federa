package azure

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/vmsilvamolina/federa/internal/perm"
)

// SubscriptionPermissions holds the Azure RBAC role assignments of a
// subscription (including those inherited from management groups) and its
// custom role definitions, as `federa collect` saves them to
// azure/permissions/<subscription>.json.
type SubscriptionPermissions struct {
	Subscription string           `json:"subscription"`
	Assignments  []RoleAssignment `json:"assignments"`
	CustomRoles  []RoleDefinition `json:"customRoles,omitempty"`
}

// RoleAssignment is an item of `az role assignment list -o json`.
type RoleAssignment struct {
	PrincipalID        string `json:"principalId"`
	RoleDefinitionName string `json:"roleDefinitionName"`
	RoleDefinitionID   string `json:"roleDefinitionId"`
	Scope              string `json:"scope"`
	Condition          string `json:"condition,omitempty"`
}

// RoleDefinition is an item of `az role definition list --custom-role-only true -o json`.
type RoleDefinition struct {
	Name        string           `json:"name"` // GUID
	RoleName    string           `json:"roleName"`
	Permissions []RolePermission `json:"permissions"`
}

type RolePermission struct {
	Actions        []string `json:"actions"`
	NotActions     []string `json:"notActions"`
	DataActions    []string `json:"dataActions"`
	NotDataActions []string `json:"notDataActions"`
}

// ParseSubscriptionPermissions parses one azure/permissions file.
func ParseSubscriptionPermissions(b []byte) (*SubscriptionPermissions, error) {
	var sp SubscriptionPermissions
	if err := json.Unmarshal(b, &sp); err != nil {
		return nil, fmt.Errorf("parse subscription permissions: %w", err)
	}
	if sp.Subscription == "" {
		return nil, errors.New("parse subscription permissions: no subscription")
	}
	return &sp, nil
}

// Built-in roles by tier. Other built-in roles are Limited.
var builtinTiers = map[string]perm.Tier{
	"Owner":       perm.Admin,
	"Contributor": perm.Admin,

	"User Access Administrator":               perm.Privesc,
	"Role Based Access Control Administrator": perm.Privesc,
	"Managed Identity Contributor":            perm.Privesc,
	"Managed Identity Operator":               perm.Privesc,
	"Virtual Machine Contributor":             perm.Privesc,
	"Key Vault Data Access Administrator":     perm.Privesc,

	"Key Vault Administrator":                   perm.Data,
	"Key Vault Contributor":                     perm.Data,
	"Key Vault Secrets Officer":                 perm.Data,
	"Key Vault Secrets User":                    perm.Data,
	"Key Vault Crypto Officer":                  perm.Data,
	"Key Vault Crypto User":                     perm.Data,
	"Key Vault Certificates Officer":            perm.Data,
	"Storage Account Contributor":               perm.Data,
	"Storage Account Key Operator Service Role": perm.Data,
	"Storage Blob Data Owner":                   perm.Data,
	"Storage Blob Data Contributor":             perm.Data,
	"Storage Blob Data Reader":                  perm.Data,
}

// Operations that classify custom roles. Data operations are matched
// against dataActions, the rest against actions.
var opTiers = []struct {
	op   string
	data bool
	tier perm.Tier
}{
	{"Microsoft.Authorization/roleAssignments/write", false, perm.Privesc},
	{"Microsoft.Authorization/roleDefinitions/write", false, perm.Privesc},
	{"Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/write", false, perm.Privesc},
	{"Microsoft.ManagedIdentity/userAssignedIdentities/assign/action", false, perm.Privesc},
	{"Microsoft.Compute/virtualMachines/runCommand/action", false, perm.Privesc},
	{"Microsoft.Storage/storageAccounts/listKeys/action", false, perm.Data},
	{"Microsoft.KeyVault/vaults/secrets/getSecret/action", true, perm.Data},
	{"Microsoft.KeyVault/vaults/keys/decrypt/action", true, perm.Data},
	{"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read", true, perm.Data},
}

// PrincipalImpact classifies the role assignments of a principal (its
// Entra object ID) in the collected subscriptions. Entra ID directory roles
// and Microsoft Graph application permissions are not seen. ok is false
// when no subscription was collected.
func PrincipalImpact(objectID string, subs []SubscriptionPermissions) (im perm.Impact, ok bool) {
	if len(subs) == 0 || objectID == "" {
		return perm.Impact{}, false
	}
	var grants []perm.Grant
	for _, sp := range subs {
		custom := map[string]RoleDefinition{}
		for _, d := range sp.CustomRoles {
			custom[strings.ToLower(d.Name)] = d
			custom[strings.ToLower(d.RoleName)] = d
		}
		for _, a := range sp.Assignments {
			if !strings.EqualFold(a.PrincipalID, objectID) {
				continue
			}
			where := a.RoleDefinitionName + " on " + ShortScope(a.Scope)
			if a.Condition != "" {
				where += " (with conditions)"
			}
			if t, ok := builtinTiers[a.RoleDefinitionName]; ok {
				grants = append(grants, perm.Grant{Tier: t, What: where})
				continue
			}
			grants = append(grants, perm.Grant{Tier: perm.Limited, What: where})
			d, ok := custom[strings.ToLower(a.RoleDefinitionID[strings.LastIndex(a.RoleDefinitionID, "/")+1:])]
			if !ok {
				d, ok = custom[strings.ToLower(a.RoleDefinitionName)]
			}
			if ok {
				grants = append(grants, d.grants(where)...)
			}
		}
	}
	return perm.Summarize(grants), true
}

func (d RoleDefinition) grants(where string) []perm.Grant {
	var out []perm.Grant
	for _, p := range d.Permissions {
		if allowsOp(p.Actions, p.NotActions, "*") && contains(p.Actions, "*") {
			out = append(out, perm.Grant{Tier: perm.Admin, What: where + ": allows *"})
		}
		for _, o := range opTiers {
			allowed := allowsOp(p.Actions, p.NotActions, o.op)
			if o.data {
				allowed = allowsOp(p.DataActions, p.NotDataActions, o.op)
			}
			if allowed {
				out = append(out, perm.Grant{Tier: o.tier, What: where + ": " + o.op})
			}
		}
	}
	return out
}

func allowsOp(actions, not []string, op string) bool {
	for _, n := range not {
		if perm.MatchAction(n, op) {
			return false
		}
	}
	for _, a := range actions {
		if perm.MatchAction(a, op) {
			return true
		}
	}
	return false
}

// ShortScope names an Azure RBAC scope for people: "subscription S",
// "resource group G", "vaults/kv (resource group G)", "management group M".
// Scopes it does not recognize are returned unchanged.
func ShortScope(scope string) string {
	parts := strings.Split(strings.Trim(scope, "/"), "/")
	switch {
	case scope == "/":
		return "root"
	case len(parts) == 4 && strings.EqualFold(parts[0], "providers") && strings.EqualFold(parts[2], "managementGroups"):
		return "management group " + parts[3]
	case len(parts) < 2 || !strings.EqualFold(parts[0], "subscriptions"):
		return scope
	case len(parts) == 2:
		return "subscription " + parts[1]
	case !strings.EqualFold(parts[2], "resourceGroups") || len(parts) < 4:
		return scope
	case len(parts) == 4:
		return "resource group " + parts[3]
	case len(parts) >= 8 && len(parts)%2 == 0 && strings.EqualFold(parts[4], "providers"):
		return parts[len(parts)-2] + "/" + parts[len(parts)-1] + " (resource group " + parts[3] + ")"
	}
	return scope
}
