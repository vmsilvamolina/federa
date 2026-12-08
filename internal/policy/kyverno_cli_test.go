package policy

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/vmsilvamolina/federa/internal/fed"
	"github.com/vmsilvamolina/federa/internal/snapshot"
)

func loadTestdata(t *testing.T) *snapshot.Snapshot {
	t.Helper()
	var files snapshot.Files
	if err := files.Discover("../../testdata"); err != nil {
		t.Fatal(err)
	}
	s, err := snapshot.Load(files)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func generate(t *testing.T, opts Options) Result {
	s := loadTestdata(t)
	g := s.Graph()
	findings := append(s.Findings(), s.GraphFindings(g, snapshot.GraphOptions{})...)
	return Kyverno(s, g, findings, opts)
}

// TestKyvernoCLI applies the generated policies to testdata/kyverno with the
// real kyverno CLI and checks every admission decision.
func TestKyvernoCLI(t *testing.T) {
	if _, err := exec.LookPath("kyverno"); err != nil {
		t.Skip("kyverno CLI not installed")
	}
	res := generate(t, Options{Clusters: []string{"eks-prod"}})
	dir := t.TempDir()
	polFile := filepath.Join(dir, "policies.yaml")
	var buf bytes.Buffer
	if err := WriteYAML(&buf, res.Policies); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(polFile, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	out, err := exec.Command("kyverno", "apply", polFile, "--resource", "../../testdata/kyverno/resources.yaml").CombinedOutput()
	// kyverno apply exits non-zero when some resource fails; parse the output instead.
	if !strings.Contains(string(out), "pass:") {
		t.Fatalf("kyverno apply failed: %v\n%s", err, out)
	}

	re := regexp.MustCompile(`policy (\S+) -> resource (\S+) failed`)
	var got []string
	for _, m := range re.FindAllStringSubmatch(string(out), -1) {
		got = append(got, m[2]+" <- "+m[1])
	}
	sort.Strings(got)
	want := []string{
		"analytics/ServiceAccount/reports <- federa-block-overtrusted-principals",
		"analytics/ServiceAccount/reports <- federa-trusted-annotations-eks-prod",
		"default/ClusterSPIFFEID/per-namespace <- federa-spiffeid-per-serviceaccount",
		"payments-az/ServiceAccount/api <- federa-trusted-annotations-eks-prod",
		"payments/ServiceAccount/legacy <- federa-block-overtrusted-principals",
		"payments/ServiceAccount/legacy <- federa-trusted-annotations-eks-prod",
		"payments/ServiceAccount/worker <- federa-trusted-annotations-eks-prod",
		"shop/ServiceAccount/newapp <- federa-block-overtrusted-principals",
		"shop/ServiceAccount/newapp <- federa-trusted-annotations-eks-prod",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("admission decisions differ.\ngot:\n  %s\nwant:\n  %s\n\nkyverno output:\n%s",
			strings.Join(got, "\n  "), strings.Join(want, "\n  "), out)
	}
	if strings.Contains(string(out), "error: 0") == false {
		t.Errorf("policy evaluation errors:\n%s", out)
	}
}

func TestBlockDefaultsSkipGraphFindings(t *testing.T) {
	res := generate(t, Options{})
	var buf bytes.Buffer
	_ = WriteYAML(&buf, res.Policies)
	// payments-s3 only has FED006 (caused by the shared dev/prod issuer):
	// blocking it would reject its legitimate user payments/api.
	if strings.Contains(buf.String(), "principal payments-s3") {
		t.Error("payments-s3 must not be blocked with default -block")
	}
	res = generate(t, Options{Block: []string{fed.FED006}})
	buf.Reset()
	_ = WriteYAML(&buf, res.Policies)
	if !strings.Contains(buf.String(), "principal payments-s3") {
		t.Error("with -block FED006, payments-s3 must be blocked")
	}
}

func TestEnforceMode(t *testing.T) {
	res := generate(t, Options{Mode: "Enforce"})
	for _, p := range res.Policies {
		if p["kind"] != "ValidatingPolicy" {
			continue
		}
		acts := p["spec"].(obj)["validationActions"].([]string)
		if len(acts) != 1 || acts[0] != "Deny" {
			t.Errorf("%v: Enforce must map to Deny, got %v", p["metadata"].(obj)["name"], acts)
		}
	}
}

func TestOneAllowlistPolicyPerCluster(t *testing.T) {
	res := generate(t, Options{})
	var names []string
	for _, p := range res.Policies {
		names = append(names, p["kind"].(string)+"/"+p["metadata"].(obj)["name"].(string))
	}
	sort.Strings(names)
	want := "ClusterRole/federa:kyverno:clusterspiffeids,ValidatingPolicy/federa-block-overtrusted-principals,ValidatingPolicy/federa-spiffeid-per-serviceaccount,ValidatingPolicy/federa-trusted-annotations-eks-dev,ValidatingPolicy/federa-trusted-annotations-eks-prod"
	if strings.Join(names, ",") != want {
		t.Errorf("policies: %v", names)
	}
}

func TestCELStringQuoting(t *testing.T) {
	if got := celString(`^a\.b$`); got != `r'^a\.b$'` {
		t.Errorf("raw string: %s", got)
	}
	if got := celString(`it's`); got != `r"it's"` {
		t.Errorf("single quote: %s", got)
	}
}
