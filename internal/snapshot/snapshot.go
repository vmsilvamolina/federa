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
//	aws/permissions/<role>.json  policies attached to the role (impact)
//	gcp/permissions/<project>.json  project IAM policy (impact)
//	azure/permissions/<sub>.json role assignments (impact)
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
	K8s, AWS, AWSProviders, GCP, GCPProviders, Azure []string
	SPIRE                                            []string
	Manifests                                        []string
	// Permissions of the principals, for their impact.
	AWSPermissions, GCPPermissions, AzurePermissions []string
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
		case parent == "permissions" && grand == "aws":
			f.AWSPermissions = append(f.AWSPermissions, p)
		case parent == "permissions" && grand == "gcp":
			f.GCPPermissions = append(f.GCPPermissions, p)
		case parent == "permissions" && grand == "azure":
			f.AzurePermissions = append(f.AzurePermissions, p)
		case parent == "providers" && grand == "aws":
			f.AWSProviders = append(f.AWSProviders, p)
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
	AWSProviders []aws.Provider
	GCP          []GCPServiceAccount
	GCPProviders []gcp.Provider
	Azure        []AzureIdentity
	SPIRE        []spire.Server
	// PrincipalIDs maps cloud identifiers used in annotations (role ARN,
	// SA email, client ID) to snapshot principal names. From _meta/manifest.json.
	PrincipalIDs map[string]string
	// ObjectIDs maps Azure principal node IDs to their Entra object ID
	// (from _meta/manifest.json), to find their role assignments.
	ObjectIDs map[string]string
	// Permissions of the principals, for Impacts.
	AWSPermissions   map[string]*aws.RolePermissions // by role name
	GCPPermissions   []gcp.ProjectPermissions
	AzurePermissions []azure.SubscriptionPermissions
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
	s.ObjectIDs = map[string]string{}
	for _, p := range f.Manifests {
		if b, ok := read(p); ok {
			var m struct {
				Principals []struct{ Cloud, Name, ID, ObjectID string } `json:"principals"`
			}
			if err := json.Unmarshal(b, &m); err != nil {
				fail(p, err)
				continue
			}
			for _, pr := range m.Principals {
				s.PrincipalIDs[pr.ID] = PrincipalID(fed.Cloud(pr.Cloud), pr.Name)
				if pr.ObjectID != "" {
					s.ObjectIDs[PrincipalID(fed.Cloud(pr.Cloud), pr.Name)] = pr.ObjectID
				}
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
	for _, p := range f.AWSProviders {
		if b, ok := read(p); ok {
			pv, err := aws.ParseProvider(b)
			if err != nil {
				fail(p, err)
				continue
			}
			s.AWSProviders = append(s.AWSProviders, *pv)
		}
	}
	for _, p := range f.AWSPermissions {
		if b, ok := read(p); ok {
			rp, err := aws.ParseRolePermissions(b)
			if err != nil {
				fail(p, err)
				continue
			}
			if s.AWSPermissions == nil {
				s.AWSPermissions = map[string]*aws.RolePermissions{}
			}
			s.AWSPermissions[rp.Role] = rp
		}
	}
	for _, p := range f.GCPPermissions {
		if b, ok := read(p); ok {
			pp, err := gcp.ParseProjectPermissions(b)
			if err != nil {
				fail(p, err)
				continue
			}
			s.GCPPermissions = append(s.GCPPermissions, *pp)
		}
	}
	for _, p := range f.AzurePermissions {
		if b, ok := read(p); ok {
			sp, err := azure.ParseSubscriptionPermissions(b)
			if err != nil {
				fail(p, err)
				continue
			}
			s.AzurePermissions = append(s.AzurePermissions, *sp)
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
	ids := s.awsClientIDs()
	for _, r := range s.AWS {
		out = append(out, aws.AnalyzeTrusts(r.Name, aws.WithProviders(r.Policy.FederatedTrusts(), ids))...)
	}
	out = append(out, gcp.AnalyzeProviders(s.GCPProviders)...)
	for _, sa := range s.GCP {
		out = append(out, gcp.AnalyzePolicy(sa.Name, sa.Policy, s.GCPProviders)...)
	}
	for _, id := range s.Azure {
		out = append(out, azure.Analyze(id.Name, id.Credentials)...)
	}
	out = append(out, s.privilegedPrincipals(out)...)
	return dedupe(out)
}

// Evaluate tests one token against every principal in every cloud.
func (s *Snapshot) Evaluate(tok fed.Token) []fed.Access {
	return s.evaluator().evaluate(tok)
}

// evaluator holds what Evaluate derives from the snapshot, so evaluating
// many tokens (Graph: every SA x every audience) parses each trust once and
// only looks at AWS roles that trust the token's issuer.
type evaluator struct {
	s          *Snapshot
	awsByIss   map[string][]awsTrusts // normalized issuer -> roles trusting it
	awsAll     []awsTrusts
	gcpMembers [][]gcp.BoundMember // parallel to s.GCP
	gcpByPool  map[string][]gcp.Provider
	gcpByIss   map[string][]int // normalized issuer -> indexes into s.GCP (sorted)
	gcpAnyIss  []int            // GCP SAs any issuer may reach: GKE pools, pools with no known provider
	azByIss    map[string][]azCreds
}

type azCreds struct {
	name  string
	creds []azure.Credential
}

type awsTrusts struct {
	name   string
	trusts []aws.FederatedTrust
}

func (s *Snapshot) evaluator() *evaluator {
	ev := &evaluator{s: s, awsByIss: map[string][]awsTrusts{}, gcpByPool: gcp.ProvidersByPool(s.GCPProviders)}
	ids := s.awsClientIDs()
	for _, r := range s.AWS {
		ts := aws.WithProviders(r.Policy.FederatedTrusts(), ids)
		ev.awsAll = append(ev.awsAll, awsTrusts{r.Name, ts})
		byIss := map[string][]aws.FederatedTrust{}
		for _, ft := range ts {
			n := fed.NormalizeIssuer(ft.Issuer)
			byIss[n] = append(byIss[n], ft)
		}
		for iss, fts := range byIss {
			ev.awsByIss[iss] = append(ev.awsByIss[iss], awsTrusts{r.Name, fts})
		}
	}
	ev.gcpByIss = map[string][]int{}
	for i, sa := range s.GCP {
		members := sa.Policy.FederatedMembers()
		ev.gcpMembers = append(ev.gcpMembers, members)
		any, issuers := false, map[string]bool{}
		for _, m := range members {
			provs := ev.gcpByPool[m.Pool]
			if gcp.IsGKEPool(m.Pool) || len(provs) == 0 {
				any = true
				break
			}
			for _, p := range provs {
				issuers[fed.NormalizeIssuer(p.Issuer())] = true
			}
		}
		if any {
			ev.gcpAnyIss = append(ev.gcpAnyIss, i)
			continue
		}
		for iss := range issuers {
			ev.gcpByIss[iss] = append(ev.gcpByIss[iss], i)
		}
	}
	ev.azByIss = map[string][]azCreds{}
	for _, id := range s.Azure {
		byIss := map[string][]azure.Credential{}
		for _, c := range id.Credentials {
			n := fed.NormalizeIssuer(c.Issuer)
			byIss[n] = append(byIss[n], c)
		}
		for iss, cs := range byIss {
			ev.azByIss[iss] = append(ev.azByIss[iss], azCreds{id.Name, cs})
		}
	}
	return ev
}

// gcpCandidates: indexes of the GCP SAs a token from issuer may reach, in
// snapshot order.
func (ev *evaluator) gcpCandidates(issuer string) []int {
	a, b := ev.gcpByIss[issuer], ev.gcpAnyIss
	out := make([]int, 0, len(a)+len(b))
	for len(a) > 0 || len(b) > 0 {
		switch {
		case len(b) == 0 || len(a) > 0 && a[0] < b[0]:
			out, a = append(out, a[0]), a[1:]
		default:
			out, b = append(out, b[0]), b[1:]
		}
	}
	return out
}

func (ev *evaluator) evaluate(tok fed.Token) []fed.Access {
	var out []fed.Access
	roles := ev.awsAll
	if tok.Issuer != "" {
		roles = ev.awsByIss[fed.NormalizeIssuer(tok.Issuer)]
	}
	for _, r := range roles {
		out = append(out, aws.EvaluateTrusts(r.name, r.trusts, tok)...)
	}
	if tok.Issuer == "" {
		for i, sa := range ev.s.GCP {
			out = append(out, gcp.EvaluateMembers(sa.Name, ev.gcpMembers[i], ev.gcpByPool, tok)...)
		}
		for _, id := range ev.s.Azure {
			out = append(out, azure.Evaluate(id.Name, id.Credentials, tok)...)
		}
		return out
	}
	iss := fed.NormalizeIssuer(tok.Issuer)
	for _, i := range ev.gcpCandidates(iss) {
		sa := ev.s.GCP[i]
		out = append(out, gcp.EvaluateMembers(sa.Name, ev.gcpMembers[i], ev.gcpByPool, tok)...)
	}
	for _, id := range ev.azByIss[iss] {
		out = append(out, azure.Evaluate(id.name, id.creds, tok)...)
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
	for _, p := range s.AWSProviders {
		for _, a := range p.ClientIDList {
			set[a] = true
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

// awsClientIDs maps each collected IAM OIDC provider ARN to its client IDs.
func (s *Snapshot) awsClientIDs() map[string][]string {
	m := make(map[string][]string, len(s.AWSProviders))
	for _, p := range s.AWSProviders {
		m[p.ARN] = p.ClientIDList
	}
	return m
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
