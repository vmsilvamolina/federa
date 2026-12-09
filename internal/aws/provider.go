package aws

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

// Provider is an IAM OIDC identity provider: the issuer AWS trusts and the
// audiences (client IDs) it accepts. STS rejects a token whose aud is not in
// ClientIDList before it looks at the role's trust policy, so a role without
// an aud condition only accepts the provider's client IDs.
//
// The JSON is the output of `aws iam get-open-id-connect-provider` plus Arn.
type Provider struct {
	ARN          string   `json:"Arn"`
	URL          string   `json:"Url"`
	ClientIDList []string `json:"ClientIDList"`
}

// ParseProvider parses one provider document.
func ParseProvider(b []byte) (*Provider, error) {
	var p Provider
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("parse OIDC provider: %w", err)
	}
	if p.ARN == "" {
		return nil, errors.New("parse OIDC provider: no Arn")
	}
	if p.ClientIDList == nil {
		p.ClientIDList = []string{}
	}
	return &p, nil
}

// WithProviders returns trusts with Audiences set from the provider each one
// names, keyed by provider ARN. Trusts whose provider is unknown keep nil
// Audiences, which accepts any aud.
func WithProviders(trusts []FederatedTrust, clientIDs map[string][]string) []FederatedTrust {
	if len(clientIDs) == 0 {
		return trusts
	}
	out := slices.Clone(trusts)
	for i := range out {
		if ids, ok := clientIDs[out[i].ProviderARN]; ok {
			out[i].Audiences = ids
		}
	}
	return out
}
