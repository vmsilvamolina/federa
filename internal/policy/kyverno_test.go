package policy

import (
	"strings"
	"testing"

	"github.com/vmsilvamolina/federa/internal/snapshot"
)

// A snapshot with a cluster but no cloud principals (nothing collected from
// the clouds) must not produce an allow-list policy: an empty list would
// reject every federation annotation.
func TestNoCloudsNoAnnotationPolicy(t *testing.T) {
	s := &snapshot.Snapshot{
		Clusters: []snapshot.Cluster{{Name: "lab", Issuer: "https://kubernetes.default.svc.cluster.local",
			ServiceAccounts: []snapshot.ServiceAccount{{Namespace: "app", Name: "web",
				Annotations: map[string]string{"eks.amazonaws.com/role-arn": "arn:aws:iam::1:role/x"}}}}},
		PrincipalIDs: map[string]string{},
	}
	res := Kyverno(s, s.Graph(), nil, Options{})
	for _, p := range res.Policies {
		if name := p["metadata"].(obj)["name"].(string); strings.HasPrefix(name, "federa-trusted-annotations") {
			t.Errorf("unexpected %s with no cloud principals", name)
		}
	}
	if len(res.Warnings) != 3 || !strings.Contains(res.Warnings[0], "no AWS principals") {
		t.Errorf("warnings: %q", res.Warnings)
	}
}
