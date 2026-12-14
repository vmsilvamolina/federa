// Package collect exports live federation configuration into a snapshot
// directory, using the cloud CLIs already authenticated on the machine
// (kubectl, aws, gcloud, az). Every command is read-only.
package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/vmsilvamolina/federa/internal/aws"
	"github.com/vmsilvamolina/federa/internal/azure"
	"github.com/vmsilvamolina/federa/internal/gcp"
	"github.com/vmsilvamolina/federa/internal/snapshot"
	"github.com/vmsilvamolina/federa/internal/spire"
)

// Runner executes a CLI and returns its stdout.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// ExecRunner runs the real binary.
func ExecRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 300 {
			msg = msg[:300] + "..."
		}
		return nil, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, msg)
	}
	return stdout.Bytes(), nil
}

// SPIRETarget locates a SPIRE server running in Kubernetes. Entries are
// read with `kubectl exec ... spire-server entry show -output json`.
type SPIRETarget struct {
	Context   string // kube context where spire-server runs
	Namespace string // default: where Pod runs (spire-mgmt in the hardened chart quickstart), else "spire-server"
	Pod       string // default "spire-server-0"
	Container string // default "spire-server"
	Binary    string // default "/opt/spire/bin/spire-server"
	Issuer    string // OIDC Discovery Provider issuer URL (required)
	// Clusters are the kube contexts whose workloads this server attests.
	// Default: Context.
	Clusters []string
}

type Options struct {
	Out                string
	K8sContexts        []string
	AWSProfiles        []string // "" = default credentials
	GCPProjects        []string
	AzureSubscriptions []string
	AzureApps          bool // also scan app registrations (slow in large tenants)
	// SkipPermissions skips what the federated principals are allowed to
	// do (IAM policies, project IAM policies, role assignments), which
	// federa uses for their impact.
	SkipPermissions bool
	SPIRE           []SPIRETarget
	Run             Runner
	Log             io.Writer
}

// Manifest records what was collected; stored at _meta/manifest.json.
type Manifest struct {
	CollectedAt time.Time   `json:"collectedAt"`
	Sources     []string    `json:"sources"`
	Principals  []Principal `json:"principals"`
	Errors      []string    `json:"errors,omitempty"`
}

// Principal maps a snapshot file name to the cloud identifiers that
// Kubernetes annotations reference (role ARN, SA email, client ID).
type Principal struct {
	Cloud string `json:"cloud"`
	Name  string `json:"name"`
	ID    string `json:"id"`
	// ObjectID is the Entra object ID of an Azure principal (the managed
	// identity's or the app's service principal), which role assignments name.
	ObjectID string `json:"objectId,omitempty"`
}

type collector struct {
	opts Options
	man  Manifest
	errs []error
	// appTenants are the Entra tenants whose app registrations were collected.
	appTenants map[string]bool
	// awsPolicies caches managed policy documents by ARN.
	awsPolicies map[string]json.RawMessage
}

func Collect(ctx context.Context, opts Options) (*Manifest, error) {
	if opts.Run == nil {
		opts.Run = ExecRunner
	}
	if opts.Log == nil {
		opts.Log = io.Discard
	}
	c := &collector{opts: opts, man: Manifest{CollectedAt: time.Now().UTC()}}

	for _, kc := range opts.K8sContexts {
		c.k8s(ctx, kc)
	}
	for _, p := range opts.AWSProfiles {
		c.aws(ctx, p)
	}
	for _, p := range opts.GCPProjects {
		c.gcp(ctx, p)
	}
	for _, s := range opts.AzureSubscriptions {
		c.azure(ctx, s)
	}
	for _, t := range opts.SPIRE {
		c.spire(ctx, t)
	}

	for _, e := range c.errs {
		c.man.Errors = append(c.man.Errors, e.Error())
	}
	if err := c.write("_meta/manifest.json", c.man); err != nil {
		c.errs = append(c.errs, err)
	}
	return &c.man, errors.Join(c.errs...)
}

func (c *collector) logf(format string, a ...any) { fmt.Fprintf(c.opts.Log, format+"\n", a...) }

func (c *collector) fail(err error) {
	c.errs = append(c.errs, err)
	c.logf("  ! %v", err)
}

func (c *collector) run(ctx context.Context, v any, name string, args ...string) bool {
	out, err := c.opts.Run(ctx, name, args...)
	if err != nil {
		c.fail(err)
		return false
	}
	if err := json.Unmarshal(out, v); err != nil {
		c.fail(fmt.Errorf("%s %s: decode output: %w", name, strings.Join(args, " "), err))
		return false
	}
	return true
}

var unsafe = strings.NewReplacer("/", "_", `\`, "_", ":", "_", "*", "_", "?", "_", `"`, "_", "<", "_", ">", "_", "|", "_", " ", "_")

func safe(s string) string { return unsafe.Replace(s) }

func (c *collector) write(rel string, v any) error {
	p := filepath.Join(c.opts.Out, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, append(b, '\n'), 0o644)
}

func (c *collector) save(rel string, v any) {
	if err := c.write(rel, v); err != nil {
		c.fail(err)
	}
}

// ---- Kubernetes ----

func (c *collector) k8s(ctx context.Context, kctx string) {
	c.logf("k8s %s", kctx)
	c.man.Sources = append(c.man.Sources, "k8s:"+kctx)

	var disc struct {
		Issuer string `json:"issuer"`
	}
	c.run(ctx, &disc, "kubectl", "--context", kctx, "get", "--raw", "/.well-known/openid-configuration")

	var list struct {
		Items []struct {
			Metadata struct {
				Namespace   string            `json:"namespace"`
				Name        string            `json:"name"`
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if !c.run(ctx, &list, "kubectl", "--context", kctx, "get", "serviceaccounts", "--all-namespaces", "-o", "json") {
		return
	}
	cl := snapshot.Cluster{Name: kctx, Issuer: disc.Issuer}
	for _, it := range list.Items {
		cl.ServiceAccounts = append(cl.ServiceAccounts, snapshot.ServiceAccount{
			Namespace: it.Metadata.Namespace, Name: it.Metadata.Name, Annotations: federationAnnotations(it.Metadata.Annotations),
		})
	}
	c.logf("  %d service accounts, issuer %q", len(cl.ServiceAccounts), cl.Issuer)
	c.save("k8s/"+safe(kctx)+".json", cl)
}

// AnnotationKeys link a service account to a cloud principal.
var AnnotationKeys = []string{
	"eks.amazonaws.com/role-arn",
	"iam.gke.io/gcp-service-account",
	"azure.workload.identity/client-id",
}

func federationAnnotations(a map[string]string) map[string]string {
	var out map[string]string
	for _, k := range AnnotationKeys {
		if v, ok := a[k]; ok {
			if out == nil {
				out = map[string]string{}
			}
			out[k] = v
		}
	}
	return out
}

// ---- AWS ----

func (c *collector) aws(ctx context.Context, profile string) {
	args := withProfile([]string{"iam", "list-roles", "--output", "json"}, profile)
	label := "default"
	if profile != "" {
		label = profile
	}
	c.logf("aws %s", label)
	c.man.Sources = append(c.man.Sources, "aws:"+label)

	var res struct {
		Roles []map[string]json.RawMessage `json:"Roles"`
	}
	if !c.run(ctx, &res, "aws", args...) {
		return
	}
	n := 0
	var federated []string
	for _, role := range res.Roles {
		var name, arn string
		_ = json.Unmarshal(role["RoleName"], &name)
		_ = json.Unmarshal(role["Arn"], &arn)
		doc := map[string]any{"Role": role}
		b, _ := json.Marshal(doc)
		pol, err := aws.ParseTrustPolicy(string(b))
		if err != nil || len(pol.FederatedTrusts()) == 0 {
			continue
		}
		c.save("aws/"+safe(name)+".json", doc)
		c.man.Principals = append(c.man.Principals, Principal{Cloud: "aws", Name: safe(name), ID: arn})
		federated = append(federated, name)
		n++
	}
	c.logf("  %d roles, %d with OIDC federation", len(res.Roles), n)
	if !c.opts.SkipPermissions {
		for _, name := range federated {
			c.awsRolePermissions(ctx, profile, name)
		}
	}

	// The providers' client IDs limit the audiences STS accepts.
	var provs struct {
		List []struct {
			Arn string `json:"Arn"`
		} `json:"OpenIDConnectProviderList"`
	}
	if !c.run(ctx, &provs, "aws", withProfile([]string{"iam", "list-open-id-connect-providers", "--output", "json"}, profile)...) {
		return
	}
	for _, p := range provs.List {
		var doc map[string]any
		if !c.run(ctx, &doc, "aws", withProfile([]string{"iam", "get-open-id-connect-provider", "--open-id-connect-provider-arn", p.Arn, "--output", "json"}, profile)...) {
			continue
		}
		doc["Arn"] = p.Arn
		delete(doc, "ThumbprintList")
		delete(doc, "Tags")
		c.save("aws/providers/"+safe(strings.TrimPrefix(p.Arn[strings.Index(p.Arn, "/")+1:], "https://"))+".json", doc)
	}
	c.logf("  %d OIDC providers", len(provs.List))
}

// awsRolePermissions saves the managed and inline policies of a role.
func (c *collector) awsRolePermissions(ctx context.Context, profile, role string) {
	run := func(v any, args ...string) bool {
		return c.run(ctx, v, "aws", withProfile(append(append([]string{"iam"}, args...), "--output", "json"), profile)...)
	}
	rp := aws.RolePermissions{Role: safe(role), Policies: []aws.PolicyDoc{}}
	var attached struct {
		AttachedPolicies []struct{ PolicyName, PolicyArn string }
	}
	if !run(&attached, "list-attached-role-policies", "--role-name", role) {
		return
	}
	for _, p := range attached.AttachedPolicies {
		doc, ok := c.awsPolicies[p.PolicyArn]
		if !ok {
			var pol struct {
				Policy struct{ DefaultVersionId string }
			}
			var ver struct {
				PolicyVersion struct{ Document json.RawMessage }
			}
			if !run(&pol, "get-policy", "--policy-arn", p.PolicyArn) ||
				!run(&ver, "get-policy-version", "--policy-arn", p.PolicyArn, "--version-id", pol.Policy.DefaultVersionId) {
				continue
			}
			doc = ver.PolicyVersion.Document
			if c.awsPolicies == nil {
				c.awsPolicies = map[string]json.RawMessage{}
			}
			c.awsPolicies[p.PolicyArn] = doc
		}
		rp.Policies = append(rp.Policies, aws.PolicyDoc{Name: p.PolicyName, ARN: p.PolicyArn, Document: doc})
	}
	var inline struct{ PolicyNames []string }
	if run(&inline, "list-role-policies", "--role-name", role) {
		for _, name := range inline.PolicyNames {
			var rpol struct{ PolicyDocument json.RawMessage }
			if run(&rpol, "get-role-policy", "--role-name", role, "--policy-name", name) {
				rp.Policies = append(rp.Policies, aws.PolicyDoc{Name: name, Document: rpol.PolicyDocument})
			}
		}
	}
	c.save("aws/permissions/"+safe(role)+".json", rp)
}

func withProfile(args []string, profile string) []string {
	if profile != "" {
		args = append(args, "--profile", profile)
	}
	return args
}

// ---- GCP ----

func (c *collector) gcp(ctx context.Context, project string) {
	c.logf("gcp %s", project)
	c.man.Sources = append(c.man.Sources, "gcp:"+project)

	var pools []struct {
		Name     string `json:"name"`
		Disabled bool   `json:"disabled"`
	}
	if c.run(ctx, &pools, "gcloud", "iam", "workload-identity-pools", "list", "--location=global", "--project", project, "--format=json") {
		for _, p := range pools {
			pool := p.Name[strings.LastIndex(p.Name, "/")+1:]
			var provs []json.RawMessage
			if c.run(ctx, &provs, "gcloud", "iam", "workload-identity-pools", "providers", "list",
				"--workload-identity-pool="+pool, "--location=global", "--project", project, "--format=json") {
				c.save("gcp/providers/"+safe(project+"_"+pool)+".json", provs)
			}
		}
		c.logf("  %d workload identity pools", len(pools))
	}

	var sas []struct {
		Email string `json:"email"`
	}
	if !c.run(ctx, &sas, "gcloud", "iam", "service-accounts", "list", "--project", project, "--format=json") {
		return
	}
	n := 0
	for _, sa := range sas {
		var raw json.RawMessage
		if !c.run(ctx, &raw, "gcloud", "iam", "service-accounts", "get-iam-policy", sa.Email, "--project", project, "--format=json") {
			continue
		}
		pol, err := gcp.ParsePolicy(raw)
		if err != nil || len(pol.FederatedMembers()) == 0 {
			continue
		}
		c.save("gcp/"+safe(sa.Email)+".json", raw)
		c.man.Principals = append(c.man.Principals, Principal{Cloud: "gcp", Name: safe(sa.Email), ID: sa.Email})
		n++
	}
	c.logf("  %d service accounts, %d with federated members", len(sas), n)
	if n > 0 && !c.opts.SkipPermissions {
		c.gcpProjectPermissions(ctx, project)
	}
}

// gcpProjectPermissions saves the project IAM policy and the permissions of
// the custom roles it binds.
func (c *collector) gcpProjectPermissions(ctx context.Context, project string) {
	pp := gcp.ProjectPermissions{Project: project}
	if !c.run(ctx, &pp.Policy, "gcloud", "projects", "get-iam-policy", project, "--format=json") {
		return
	}
	for _, role := range pp.Policy.CustomRoleNames() {
		parts := strings.Split(role, "/") // projects/P/roles/R or organizations/O/roles/R
		if len(parts) != 4 || parts[2] != "roles" {
			continue
		}
		scope := "--project"
		if parts[0] == "organizations" {
			scope = "--organization"
		}
		var def struct {
			IncludedPermissions []string `json:"includedPermissions"`
		}
		if c.run(ctx, &def, "gcloud", "iam", "roles", "describe", parts[3], scope, parts[1], "--format=json") {
			if pp.CustomRoles == nil {
				pp.CustomRoles = map[string][]string{}
			}
			pp.CustomRoles[role] = def.IncludedPermissions
		}
	}
	c.save("gcp/permissions/"+safe(project)+".json", pp)
}

// ---- Azure ----

func (c *collector) azure(ctx context.Context, sub string) {
	c.logf("azure %s", sub)
	c.man.Sources = append(c.man.Sources, "azure:"+sub)
	c.azureIdentities(ctx, sub)
	if c.opts.AzureApps {
		c.azureApps(ctx, sub)
	}
	if !c.opts.SkipPermissions {
		c.azurePermissions(ctx, sub)
	}
}

// azurePermissions saves the subscription's role assignments, inherited
// ones included, and its custom roles.
func (c *collector) azurePermissions(ctx context.Context, sub string) {
	sp := azure.SubscriptionPermissions{Subscription: sub}
	if !c.run(ctx, &sp.Assignments, "az", "role", "assignment", "list", "--all", "--include-inherited", "--subscription", sub, "-o", "json") ||
		!c.run(ctx, &sp.CustomRoles, "az", "role", "definition", "list", "--custom-role-only", "true", "--subscription", sub, "-o", "json") {
		return
	}
	c.logf("  %d role assignments", len(sp.Assignments))
	c.save("azure/permissions/"+safe(sub)+".json", sp)
}

func (c *collector) azureIdentities(ctx context.Context, sub string) {
	var ids []struct {
		Name          string `json:"name"`
		ResourceGroup string `json:"resourceGroup"`
		ClientID      string `json:"clientId"`
		PrincipalID   string `json:"principalId"`
	}
	if c.run(ctx, &ids, "az", "identity", "list", "--subscription", sub, "-o", "json") {
		n := 0
		for _, id := range ids {
			var creds []json.RawMessage
			if !c.run(ctx, &creds, "az", "identity", "federated-credential", "list",
				"--identity-name", id.Name, "--resource-group", id.ResourceGroup, "--subscription", sub, "-o", "json") || len(creds) == 0 {
				continue
			}
			c.save("azure/"+safe(id.Name)+".json", creds)
			c.man.Principals = append(c.man.Principals, Principal{Cloud: "azure", Name: safe(id.Name), ID: id.ClientID, ObjectID: id.PrincipalID})
			n++
		}
		c.logf("  %d managed identities, %d with federated credentials", len(ids), n)
	}
}

func (c *collector) azureApps(ctx context.Context, sub string) {
	// az ad reads the tenant of the active az account, whatever --subscription
	// says: collect apps only when that is the subscription's tenant, and once
	// per tenant.
	var subAcct, active struct {
		TenantID string `json:"tenantId"`
	}
	if !c.run(ctx, &subAcct, "az", "account", "show", "--subscription", sub, "-o", "json") ||
		!c.run(ctx, &active, "az", "account", "show", "-o", "json") {
		return
	}
	if subAcct.TenantID != active.TenantID {
		c.fail(fmt.Errorf("azure %s: app registrations skipped: the active az account is in tenant %s, the subscription in tenant %s (run: az account set --subscription %s)",
			sub, active.TenantID, subAcct.TenantID, sub))
		return
	}
	if c.appTenants[subAcct.TenantID] {
		c.logf("  app registrations of tenant %s already collected", subAcct.TenantID)
		return
	}
	if c.appTenants == nil {
		c.appTenants = map[string]bool{}
	}
	c.appTenants[subAcct.TenantID] = true
	var apps []struct {
		AppID       string `json:"appId"`
		DisplayName string `json:"displayName"`
	}
	if !c.run(ctx, &apps, "az", "ad", "app", "list", "--all", "--query", "[].{appId:appId,displayName:displayName}", "-o", "json") {
		return
	}
	n := 0
	for _, app := range apps {
		var creds []json.RawMessage
		if !c.run(ctx, &creds, "az", "ad", "app", "federated-credential", "list", "--id", app.AppID, "-o", "json") || len(creds) == 0 {
			continue
		}
		name := safe("app-" + app.DisplayName)
		c.save("azure/"+name+".json", creds)
		pr := Principal{Cloud: "azure", Name: name, ID: app.AppID}
		if !c.opts.SkipPermissions {
			// Role assignments name the app's service principal.
			var sps []string
			if c.run(ctx, &sps, "az", "ad", "sp", "list", "--filter", "appId eq '"+app.AppID+"'", "--query", "[].id", "-o", "json") && len(sps) == 1 {
				pr.ObjectID = sps[0]
			}
		}
		c.man.Principals = append(c.man.Principals, pr)
		n++
	}
	c.logf("  %d app registrations, %d with federated credentials", len(apps), n)
}

// ---- SPIRE ----

func (c *collector) spire(ctx context.Context, t SPIRETarget) {
	def := func(v *string, d string) {
		if *v == "" {
			*v = d
		}
	}
	def(&t.Pod, "spire-server-0")
	if t.Namespace == "" {
		t.Namespace = c.findPodNamespace(ctx, t.Context, t.Pod)
	}
	def(&t.Namespace, "spire-server")
	def(&t.Container, "spire-server")
	def(&t.Binary, "/opt/spire/bin/spire-server")
	if len(t.Clusters) == 0 {
		t.Clusters = []string{t.Context}
	}
	c.logf("spire %s (%s/%s)", t.Context, t.Namespace, t.Pod)
	c.man.Sources = append(c.man.Sources, "spire:"+t.Context)
	if t.Issuer == "" {
		c.fail(fmt.Errorf("spire %s: issuer is required (SPIRE OIDC Discovery Provider URL)", t.Context))
		return
	}

	var res struct {
		Entries []json.RawMessage `json:"entries"`
	}
	if !c.run(ctx, &res, "kubectl", "--context", t.Context, "-n", t.Namespace, "exec", t.Pod, "-c", t.Container,
		"--", t.Binary, "entry", "show", "-output", "json") {
		return
	}
	out := map[string]any{"name": t.Context, "issuer": t.Issuer, "clusters": t.Clusters, "entries": res.Entries}
	var srv spire.Server
	if b, err := json.Marshal(map[string]any{"entries": res.Entries}); err == nil && json.Unmarshal(b, &srv) == nil {
		if uids := srv.PodUIDs(); len(uids) > 0 {
			pods := c.spirePods(ctx, t.Clusters, uids)
			out["pods"] = pods
			c.logf("  %d pod-bound entries, %d resolved to service accounts", len(uids), len(pods))
		}
	}
	c.save("spire/"+safe(t.Context)+".json", out)
	c.logf("  %d registration entries", len(res.Entries))
}

// findPodNamespace returns the namespace of the only pod named pod, or "".
func (c *collector) findPodNamespace(ctx context.Context, kctx, pod string) string {
	out, err := c.opts.Run(ctx, "kubectl", "--context", kctx, "get", "pods", "--all-namespaces",
		"--field-selector", "metadata.name="+pod, "-o", "jsonpath={.items[*].metadata.namespace}")
	if err != nil {
		return ""
	}
	if ns := strings.Fields(string(out)); len(ns) == 1 {
		return ns[0]
	}
	return ""
}

// spirePods resolves the k8s:pod-uid selectors of spire-controller-manager
// entries to service accounts, reading pods from every attested cluster.
func (c *collector) spirePods(ctx context.Context, clusters, uids []string) map[string]spire.Pod {
	want := map[string]bool{}
	for _, u := range uids {
		want[u] = true
	}
	pods := map[string]spire.Pod{}
	for _, kctx := range clusters {
		var list struct {
			Items []struct {
				Metadata struct {
					UID, Namespace string
				} `json:"metadata"`
				Spec struct {
					ServiceAccountName string `json:"serviceAccountName"`
				} `json:"spec"`
			} `json:"items"`
		}
		if !c.run(ctx, &list, "kubectl", "--context", kctx, "get", "pods", "--all-namespaces", "-o", "json") {
			continue
		}
		for _, p := range list.Items {
			if !want[p.Metadata.UID] {
				continue
			}
			sa := p.Spec.ServiceAccountName
			if sa == "" {
				sa = "default"
			}
			pods[p.Metadata.UID] = spire.Pod{Cluster: kctx, Namespace: p.Metadata.Namespace, ServiceAccount: sa}
		}
	}
	return pods
}
