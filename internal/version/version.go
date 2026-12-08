// Package version holds build information, set with -ldflags at release time:
//
//	-X github.com/vmsilvamolina/federa/internal/version.Version=v0.6.0
//	-X github.com/vmsilvamolina/federa/internal/version.Commit=abc123
package version

import "runtime/debug"

var (
	Version = "dev"
	Commit  = ""
)

// String returns "version (commit)" using VCS info from the Go build when
// ldflags were not set (e.g. go install).
func String() string {
	v, c := Version, Commit
	if info, ok := debug.ReadBuildInfo(); ok {
		if v == "dev" && info.Main.Version != "" && info.Main.Version != "(devel)" {
			v = info.Main.Version
		}
		if c == "" {
			for _, s := range info.Settings {
				if s.Key == "vcs.revision" && len(s.Value) >= 7 {
					c = s.Value[:7]
				}
			}
		}
	}
	if c != "" {
		return v + " (" + c + ")"
	}
	return v
}
