package snapshot

import (
	"strings"
	"testing"

	"github.com/vmsilvamolina/federa/internal/fed"
)

func TestImpactOnTestdata(t *testing.T) {
	var files Files
	if err := files.Discover("../../testdata"); err != nil {
		t.Fatal(err)
	}
	s, err := Load(files)
	if err != nil {
		t.Fatal(err)
	}
	imp := s.Impacts()
	for node, want := range map[string]string{
		"aws:wildcard-role":   "admin",
		"aws:ci-deployer":     "privesc",
		"aws:payments-s3":     "limited",
		"gcp:analytics-admin": "admin", // name from the manifest's email
		"azure:legacy-app":    "admin", // object ID from the manifest
		"azure:payments-kv":   "data",
	} {
		if got := imp[node].Tier.String(); got != want {
			t.Errorf("%s: impact %s, want %s", node, got, want)
		}
	}

	fed010 := map[string]fed.Finding{}
	for _, f := range s.Findings() {
		if f.ID == fed.FED010 {
			fed010[PrincipalID(f.Cloud, f.Principal)] = f
		}
	}
	if len(fed010) != 4 {
		t.Errorf("FED010 on admin/privesc principals only, got %d: %+v", len(fed010), fed010)
	}
	if f := fed010["azure:legacy-app"]; f.Severity != fed.SevCritical || !strings.Contains(f.Message, "FED002, FED007") {
		t.Errorf("weak trust makes FED010 critical: %+v", f)
	}

	g := s.Graph()
	for _, r := range CanBecome(g, SAID("eks-prod", "default", "default")) {
		if r.Impact != "admin" || r.Permissions == "" {
			t.Errorf("can-become should carry the impact: %+v", r)
		}
	}
}
