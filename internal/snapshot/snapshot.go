// Package snapshot loads exported federation configuration for every cloud
// and Kubernetes cluster, and answers questions over it.
//
// Directory layout (as written by `federa collect`):
//
//	k8s/<context>.json           cluster issuer + service accounts
//	aws/<role>.json              IAM role (get-role output or trust policy)
//	gcp/<sa-email>.json          service account IAM policy
//	gcp/providers/<pool>.json    WIF providers
//	azure/<identity>.json        federated identity credentials
//	spire/<server>.json          SPIRE issuer + registration entries
package snapshot

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/vmsilvamolina/federa/internal/aws"
	"github.com/vmsilvamolina/federa/internal/azure"
	"github.com/vmsilvamolina/federa/internal/fed"
	"github.com/vmsilvamolina/federa/internal/gcp"
	"github.com/vmsilvamolina/federa/internal/spire"
)

// Files lists input files per kind.
type Files struct {
	K8s, AWS, GCP, GCPProviders, Azure []string
	SPIRE                              []string
	Manifests                          []string
}

func (f Files) Empty() bool {
	return len(f.K8s)+len(f.AWS)+len(f.GCP)+len(f.Azure)+len(f.SPIRE) == 0
}

// Discover adds the files under dir to f, classified by parent folder.
func (f *Files) Discover(dir string) error {
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || filepath.Ext(p) != ".json" {
			return nil
		}
		parent := filepath.Base(filepath.Dir(p))
		grand := filepath.Base(filepath.Dir(filepath.Dir(p)))
		switch {
		case parent == "_meta" && filepath.Base(p) == "manifest.json":
			f.Manifests = append(f.Manifests, p)
		case parent == "providers" && grand == "gcp":
			f.GCPProviders = append(f.GCPProviders, p)
		case parent == "k8s":
			f.K8s = append(f.K8s, p)
		case parent == "aws":
			f.AWS = append(f.AWS, p)
		case parent == "gcp":
			f.GCP = append(f.GCP, p)
		case parent == "spire":
			f.SPIRE = append(f.SPIRE, p)
		case parent == "azure":
			f.Azure = append(f.Azure, p)
		}
		return nil
	})
}

type Cluster struct {
	Name            string           `json:"name"`
	Issuer          string           `json:"issuer"`
	ServiceAccounts []ServiceAccount `json:"serviceAccounts"`
}

type ServiceAccount struct {
	Namespace   string            `json:"namespace"`
	Name        string            `json:"name"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

func (sa ServiceAccount) Subject() string {
	return "system:serviceaccount:" + sa.Namespace + ":" + sa.Name
}

type AWSRole struct {
	Name   string
	Policy *aws.TrustPolicy
}

type GCPServiceAccount struct {
	Name   string
	Policy *gcp.Policy
}

type AzureIdentity struct {
	Name        string
	Credentials []azure.Credential
}

type Snapshot struct {
	Clusters     []Cluster
	AWS          []AWSRole
	GCP          []GCPServiceAccount
	GCPProviders []gcp.Provider
	Azure        []AzureIdentity
	SPIRE        []spire.Server
	// PrincipalIDs maps cloud identifiers used in annotations (role ARN,
	// SA email, client ID) to snapshot principal names. From _meta/manifest.json.
	PrincipalIDs map[string]string
	// Sources maps "cloud:name" (and "spiffe:<id>", "k8s:<cluster>") to the
	// file it was loaded from, for report locations.
	Sources map[string]string
}

func nameOf(path string) string {
	return strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
}

// Load reads every file. Unparseable files are reported in the joined error;
// the rest are still loaded.
func Load(f Files) (*Snapshot, error) {
	s := &Snapshot{Sources: map[string]string{}}
	var errs []error
	read := func(p string) ([]byte, bool) {
		b, err := os.ReadFile(p)
		if err != nil {
			errs = append(errs, err)
			return nil, false
		}
		return b, true
	}
	fail := func(p string, err error) { errs = append(errs, fmt.Errorf("%s: %w", p, err)) }

	for _, p := range f.K8s {
		if b, ok := read(p); ok {
			var c Cluster
			if err := json.Unmarshal(b, &c); err != nil {
				fail(p, err)
				continue
			}
			if c.Name == "" {
				c.Name = nameOf(p)
			}
			s.Sources["k8s:"+c.Name] = p
			s.Clusters = append(s.Clusters, c)
		}
	}
	s.PrincipalIDs = map[string]string{}
	for _, p := range f.Manifests {
		if b, ok := read(p); ok {
			var m struct {
				Principals []struct{ Cloud, Name, ID string } `json:"principals"`
			}
			if err := json.Unmarshal(b, &m); err != nil {
				fail(p, err)
				continue
			}
			for _, pr := range m.Principals {
				s.PrincipalIDs[pr.ID] = PrincipalID(fed.Cloud(pr.Cloud), pr.Name)
			}
		}
	}
	for _, p := range f.AWS {
		if b, ok := read(p); ok {
			pol, err := aws.ParseTrustPolicy(string(b))
			if err != nil {
				fail(p, err)
				continue
			}
			s.AWS = append(s.AWS, AWSRole{Name: nameOf(p), Policy: pol})
			s.Sources["aws:"+nameOf(p)] = p
		}
	}
	for _, p := range f.GCPProviders {
		if b, ok := read(p); ok {
			ps, err := gcp.ParseProviders(b)
			if err != nil {
				fail(p, err)
				continue
			}
			s.GCPProviders = append(s.GCPProviders, ps...)
			for _, pv := range ps {
				s.Sources["gcp:"+pv.Name] = p
			}
		}
	}
	for _, p := range f.GCP {
		if b, ok := read(p); ok {
			pol, err := gcp.ParsePolicy(b)
			if err != nil {
				fail(p, err)
				continue
			}
			s.GCP = append(s.GCP, GCPServiceAccount{Name: nameOf(p), Policy: pol})
			s.Sources["gcp:"+nameOf(p)] = p
		}
	}
	for _, p := range f.Azure {
		if b, ok := read(p); ok {
			cs, err := azure.ParseCredentials(b)
			if err != nil {
				fail(p, err)
				continue
			}
			s.Azure = append(s.Azure, AzureIdentity{Name: nameOf(p), Credentials: cs})
			s.Sources["azure:"+nameOf(p)] = p
		}
	}
	for _, p := range f.SPIRE {
		if b, ok := read(p); ok {
			srv, err := spire.Parse(b)
			if err != nil {
				fail(p, err)
				continue
			}
			if srv.Name == "" {
				srv.Name = nameOf(p)
			}
			if srv.Issuer == "" {
				fail(p, errors.New("SPIRE snapshot has no issuer (OIDC Discovery Provider URL): its SPIFFE IDs cannot be matched to cloud trusts"))
			}
			s.SPIRE = append(s.SPIRE, *srv)
			for _, e := range srv.Entries {
				s.Sources["spiffe:"+e.SPIFFEID.String()] = p
			}
		}
	}
	return s, errors.Join(errs...)
}

// Findings runs every analyzer.
func (s *Snapshot) Findings() []fed.Finding {
	var out []fed.Finding
	for _, r := range s.AWS {
		out = append(out, aws.Analyze(r.Name, r.Policy)...)
	}
	out = append(out, gcp.AnalyzeProviders(s.GCPProviders)...)
	for _, sa := range s.GCP {
		out = append(out, gcp.AnalyzePolicy(sa.Name, sa.Policy, s.GCPProviders)...)
	}
	for _, id := range s.Azure {
		out = append(out, azure.Analyze(id.Name, id.Credentials)...)
	}
	return dedupe(out)
}

// Evaluate tests one token against every principal in every cloud.
func (s *Snapshot) Evaluate(tok fed.Token) []fed.Access {
	var out []fed.Access
	for _, r := range s.AWS {
		out = append(out, aws.Evaluate(r.Name, r.Policy, tok)...)
	}
	for _, sa := range s.GCP {
		out = append(out, gcp.Evaluate(sa.Name, sa.Policy, s.GCPProviders, tok)...)
	}
	for _, id := range s.Azure {
		out = append(out, azure.Evaluate(id.Name, id.Credentials, tok)...)
	}
	return out
}

// Audiences returns every audience a token could be minted for that some
// trust in the snapshot accepts. "" stands for each cloud's default.
// A Kubernetes workload can request a projected token for any audience, so
// all of them are relevant when computing what it can become.
func (s *Snapshot) Audiences() []string {
	set := map[string]bool{"": true}
	for _, a := range fed.DefaultAudience {
		set[a] = true
	}
	for _, r := range s.AWS {
		for _, ft := range r.Policy.FederatedTrusts() {
			for _, c := range ft.Conditions["aud"] {
				for _, v := range c.Values {
					if !fed.HasWildcard(v) {
						set[v] = true
					}
				}
			}
		}
	}
	for _, p := range s.GCPProviders {
		if p.OIDC != nil {
			for _, a := range p.OIDC.AllowedAudiences {
				set[a] = true
			}
		}
	}
	for _, id := range s.Azure {
		for _, c := range id.Credentials {
			for _, a := range c.Audiences {
				set[a] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for a := range set {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

func dedupe(fs []fed.Finding) []fed.Finding {
	seen := map[fed.Finding]bool{}
	var out []fed.Finding
	for _, f := range fs {
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	return out
}

// SourceOf returns the snapshot file a finding refers to, or "".
func (s *Snapshot) SourceOf(f fed.Finding) string {
	if s.Sources == nil {
		return ""
	}
	if f.Resource != nil && f.Cloud == fed.K8s {
		return s.Sources["k8s:"+f.Resource.Cluster]
	}
	switch f.Cloud {
	case fed.K8s: // FED004: principal is "clusterA,clusterB"
		return s.Sources["k8s:"+strings.Split(f.Principal, ",")[0]]
	case fed.SPIFFE:
		return s.Sources["spiffe:"+f.Principal]
	default:
		return s.Sources[string(f.Cloud)+":"+f.Principal]
	}
}
