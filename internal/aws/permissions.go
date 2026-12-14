package aws

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/vmsilvamolina/federa/internal/perm"
)

// RolePermissions holds the identity policies of a role: its attached
// managed policies and its inline policies, as `federa collect` saves them
// to aws/permissions/<role>.json.
type RolePermissions struct {
	Role     string      `json:"role"`
	Policies []PolicyDoc `json:"policies"`
}

// PolicyDoc is one policy: Arn is empty for inline policies. Document is the
// policy JSON, as an object or as the (URL-encoded) string IAM returns.
type PolicyDoc struct {
	Name     string          `json:"name"`
	ARN      string          `json:"arn,omitempty"`
	Document json.RawMessage `json:"document"`
}

// ParseRolePermissions parses one aws/permissions file.
func ParseRolePermissions(b []byte) (*RolePermissions, error) {
	var rp RolePermissions
	if err := json.Unmarshal(b, &rp); err != nil {
		return nil, fmt.Errorf("parse role permissions: %w", err)
	}
	if rp.Role == "" {
		return nil, errors.New("parse role permissions: no role")
	}
	return &rp, nil
}

type permStatement struct {
	Effect      string          `json:"Effect"`
	Action      StringOrSlice   `json:"Action"`
	NotAction   StringOrSlice   `json:"NotAction"`
	Resource    StringOrSlice   `json:"Resource"`
	NotResource StringOrSlice   `json:"NotResource"`
	Condition   json.RawMessage `json:"Condition"`
}

// parsePolicy decodes a policy document: an object, a JSON string holding
// one, or a URL-encoded string. Statement may be one object or a list.
func parsePolicy(raw json.RawMessage) ([]permStatement, error) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		if strings.HasPrefix(strings.TrimSpace(s), "%7B") {
			dec, err := url.QueryUnescape(s)
			if err != nil {
				return nil, err
			}
			s = dec
		}
		raw = json.RawMessage(s)
	}
	var doc struct {
		Statement json.RawMessage `json:"Statement"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	var many []permStatement
	if err := json.Unmarshal(doc.Statement, &many); err == nil {
		return many, nil
	}
	var one permStatement
	if err := json.Unmarshal(doc.Statement, &one); err != nil {
		return nil, err
	}
	return []permStatement{one}, nil
}

// Actions that give a role other permissions or identities.
var privescActions = []string{
	"iam:AttachRolePolicy", "iam:AttachUserPolicy", "iam:AttachGroupPolicy",
	"iam:PutRolePolicy", "iam:PutUserPolicy", "iam:PutGroupPolicy",
	"iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion",
	"iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile",
	"iam:UpdateAssumeRolePolicy", "iam:AddUserToGroup", "iam:CreateOpenIDConnectProvider",
	"iam:PassRole", "sts:AssumeRole",
}

// Actions that read secrets, keys or data.
var dataActions = []string{
	"secretsmanager:GetSecretValue",
	"ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath",
	"kms:Decrypt", "s3:GetObject", "dynamodb:Scan",
}

// broadResource: the statement applies to every resource of some type
// ("*", "arn:aws:s3:::*", "arn:aws:iam::1:role/*",
// "arn:aws:secretsmanager:*:*:secret:*"), not to named ones
// ("arn:aws:s3:::bucket/*", "arn:aws:iam::1:role/app-*").
func (st permStatement) broadResource() (string, bool) {
	if len(st.NotResource) > 0 {
		return "all resources but " + strings.Join(st.NotResource, ", "), true
	}
	for _, r := range st.Resource {
		if isBroad(r) {
			return r, true
		}
	}
	return "", false
}

func isBroad(r string) bool {
	parts := strings.SplitN(r, ":", 6) // arn:partition:service:region:account:resource
	if len(parts) < 6 {
		return strings.Trim(r, "*") == ""
	}
	rid := parts[5]
	// Strip the resource type ("role/", "secret:", "table/"); S3 has none.
	if i := strings.IndexAny(rid, "/:"); i > 0 && parts[2] != "s3" && !strings.Contains(rid[:i], "*") {
		rid = rid[i+1:]
	}
	return strings.Trim(rid, "*/") == ""
}

func (st permStatement) allows(action string) bool {
	if len(st.NotAction) > 0 {
		for _, p := range st.NotAction {
			if perm.MatchAction(p, action) {
				return false
			}
		}
		return true
	}
	for _, p := range st.Action {
		if perm.MatchAction(p, action) {
			return true
		}
	}
	return false
}

// Impact classifies the role's permissions. Explicit Deny statements without
// conditions on every resource are honored. Permissions boundaries, SCPs,
// session policies and resource policies are not seen: the result is what
// the role's own policies allow.
func (rp *RolePermissions) Impact() perm.Impact {
	type stmt struct {
		permStatement
		policy string
	}
	var allow, deny []stmt
	var grants []perm.Grant
	for _, p := range rp.Policies {
		name := p.Name
		if p.ARN == "" {
			name = "inline " + name
		}
		sts, err := parsePolicy(p.Document)
		if err != nil {
			grants = append(grants, perm.Grant{Tier: perm.Limited, What: name + ": policy not understood"})
			continue
		}
		for _, st := range sts {
			switch {
			case strings.EqualFold(st.Effect, "Deny"):
				if len(st.Condition) == 0 && len(st.Resource) == 1 && st.Resource[0] == "*" {
					deny = append(deny, stmt{st, name})
				}
			case strings.EqualFold(st.Effect, "Allow"):
				allow = append(allow, stmt{st, name})
				grants = append(grants, perm.Grant{Tier: perm.Limited, What: name})
			}
		}
	}
	denied := func(action string) bool {
		for _, d := range deny {
			if d.allows(action) {
				return true
			}
		}
		return false
	}
	for _, st := range allow {
		res, broad := st.broadResource()
		if !broad {
			continue
		}
		cond := ""
		if len(st.Condition) > 0 {
			cond = " (with conditions)"
		}
		if !denied("*") && res == "*" && len(st.NotResource) == 0 {
			if len(st.NotAction) == 0 && st.allows("*") && contains(st.Action, "*") {
				grants = append(grants, perm.Grant{Tier: perm.Admin, What: fmt.Sprintf("%s: allows * on *%s", st.policy, cond)})
				continue
			}
			if len(st.NotAction) > 0 {
				grants = append(grants, perm.Grant{Tier: perm.Admin, What: fmt.Sprintf("%s: allows every action except %s on *%s",
					st.policy, strings.Join(st.NotAction, ", "), cond)})
			}
		}
		for _, list := range []struct {
			tier    perm.Tier
			actions []string
		}{{perm.Privesc, privescActions}, {perm.Data, dataActions}} {
			for _, a := range list.actions {
				if st.allows(a) && !denied(a) {
					grants = append(grants, perm.Grant{Tier: list.tier, What: fmt.Sprintf("%s: allows %s on %s%s", st.policy, a, res, cond)})
				}
			}
		}
	}
	return perm.Summarize(grants)
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}
