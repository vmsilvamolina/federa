package snapshot

import (
	"os"
	"testing"
)

// TestPerfProfile loads a snapshot and builds the graph and findings, for
// profiling on large inputs (skipped unless FEDERA_PERF_DIR is set):
//
//	python3 scripts/gen-synthetic.py /tmp/big 5 4000 1000 300 300
//	FEDERA_PERF_DIR=/tmp/big go test ./internal/snapshot -run TestPerfProfile -cpuprofile cpu.out
func TestPerfProfile(t *testing.T) {
	dir := os.Getenv("FEDERA_PERF_DIR")
	if dir == "" {
		t.Skip()
	}
	var f Files
	if err := f.Discover(dir); err != nil {
		t.Fatal(err)
	}
	s, err := Load(f)
	if err != nil {
		t.Fatal(err)
	}
	g := s.Graph()
	s.GraphFindings(g, GraphOptions{})
}
