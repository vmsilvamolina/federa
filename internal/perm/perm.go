// Package perm describes what a cloud principal is allowed to do once a
// workload has become it: its impact, from the permissions collected for it.
package perm

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/vmsilvamolina/federa/internal/fed"
)

// Tier ranks how much a principal's permissions give away.
type Tier int

const (
	// None: permissions were collected and the principal holds none.
	None Tier = iota
	// Limited: permissions that are neither Data, Privesc nor Admin.
	Limited
	// Data: reads secrets, keys or data across a whole scope.
	Data
	// Privesc: can give itself, or obtain, other permissions or identities.
	Privesc
	// Admin: can change every resource in its scope.
	Admin
)

var tierNames = []string{"none", "limited", "data", "privesc", "admin"}

func (t Tier) String() string {
	if t < None || t > Admin {
		return fmt.Sprintf("tier(%d)", int(t))
	}
	return tierNames[t]
}

// ParseTier parses a tier name.
func ParseTier(s string) (Tier, error) {
	for i, n := range tierNames {
		if strings.EqualFold(s, n) {
			return Tier(i), nil
		}
	}
	return None, fmt.Errorf("unknown impact %q (want %s)", s, strings.Join(tierNames, ", "))
}

func (t Tier) MarshalJSON() ([]byte, error) { return json.Marshal(t.String()) }

func (t *Tier) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := ParseTier(s)
	*t = v
	return err
}

// Grant is one permission that puts the principal in a tier, with the
// evidence for it: the policy or role, the action and the scope.
type Grant struct {
	Tier Tier   `json:"tier"`
	What string `json:"what"`
}

// Impact is the highest tier among a principal's grants.
type Impact struct {
	Tier   Tier    `json:"tier"`
	Grants []Grant `json:"grants,omitempty"`
}

// Summarize sorts grants by tier (highest first), drops duplicates and sets
// the tier. No grants means None.
func Summarize(grants []Grant) Impact {
	seen := map[Grant]bool{}
	var gs []Grant
	for _, g := range grants {
		if !seen[g] {
			seen[g] = true
			gs = append(gs, g)
		}
	}
	sort.SliceStable(gs, func(i, j int) bool { return gs[i].Tier > gs[j].Tier })
	im := Impact{Grants: gs}
	if len(gs) > 0 {
		im.Tier = gs[0].Tier
	}
	return im
}

// Top returns the evidence of the grants in the impact's own tier, at most n.
func (im Impact) Top(n int) []string {
	var out []string
	for _, g := range im.Grants {
		if g.Tier != im.Tier || len(out) == n {
			break
		}
		out = append(out, g.What)
	}
	return out
}

// Summary is a one-line description: the tier and its top evidence.
func (im Impact) Summary() string {
	top := im.Top(2)
	more := 0
	for _, g := range im.Grants {
		if g.Tier == im.Tier {
			more++
		}
	}
	more -= len(top)
	s := strings.Join(top, "; ")
	if more > 0 {
		s += fmt.Sprintf("; +%d more", more)
	}
	return s
}

// MatchAction reports whether an IAM-style action pattern ("s3:Get*",
// "Microsoft.Storage/*/read") matches action, ignoring case.
func MatchAction(pattern, action string) bool {
	return fed.Glob(strings.ToLower(pattern), strings.ToLower(action))
}
