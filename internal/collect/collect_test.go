package collect

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/vmsilvamolina/federa/internal/fed"
	"github.com/vmsilvamolina/federa/internal/snapshot"
)

const issuer = "https://oidc.eks.us-east-1.amazonaws.com/id/ABC"

// fakeCLI answers commands by their joined argv.
var fakeCLI = map[string]string{
	// spire-controller-manager style: one entry per pod, selected by pod UID.
	"kubectl --context cm get --raw /.well-known/openid-configuration": `{"issuer":"https://cm.example"}`,
	"kubectl --context cm get serviceaccounts --all-namespaces -o json": `{"items":[
		{"metadata":{"namespace":"batch","name":"a"}},{"metadata":{"namespace":"batch","name":"b"}},{"metadata":{"namespace":"payments","name":"api"}}]}`,
	"kubectl --context cm get pods --all-namespaces --field-selector metadata.name=spire-server-0 -o jsonpath={.items[*].metadata.namespace}": "spire-mgmt",
	"kubectl --context cm -n spire-mgmt exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server entry show -output json": `{"entries":[
		{"id":"p1","spiffe_id":{"trust_domain":"example.org","path":"/ns/payments/sa/api"},
		 "parent_id":{"trust_domain":"example.org","path":"/spire/agent/k8s_psat/cm/n1"},"selectors":[{"type":"k8s","value":"pod-uid:u1"}]},
		{"id":"p2","spiffe_id":{"trust_domain":"example.org","path":"/ns/batch"},
		 "parent_id":{"trust_domain":"example.org","path":"/spire/agent/k8s_psat/cm/n1"},"selectors":[{"type":"k8s","value":"pod-uid:u2"}]},
		{"id":"p3","spiffe_id":{"trust_domain":"example.org","path":"/ns/batch"},
		 "parent_id":{"trust_domain":"example.org","path":"/spire/agent/k8s_psat/cm/n1"},"selectors":[{"type":"k8s","value":"pod-uid:u3"}]},
		{"id":"p4","spiffe_id":{"trust_domain":"example.org","path":"/ns/payments/sa/gone"},
		 "parent_id":{"trust_domain":"example.org","path":"/spire/agent/k8s_psat/cm/n1"},"selectors":[{"type":"k8s","value":"pod-uid:u-deleted"}]}],"next_page_token":""}`,
	"kubectl --context cm get pods --all-namespaces -o json": `{"items":[
		{"metadata":{"uid":"u1","namespace":"payments"},"spec":{"serviceAccountName":"api"}},
		{"metadata":{"uid":"u2","namespace":"batch"},"spec":{"serviceAccountName":"a"}},
		{"metadata":{"uid":"u3","namespace":"batch"},"spec":{"serviceAccountName":"b"}},
		{"metadata":{"uid":"u-other","namespace":"x"},"spec":{}}]}`,
	"kubectl --context prod get --raw /.well-known/openid-configuration": `{"issuer":"` + issuer + `"}`,
	"kubectl --context prod get serviceaccounts --all-namespaces -o json": `{"items":[
		{"metadata":{"namespace":"payments","name":"api","annotations":{"eks.amazonaws.com/role-arn":"arn:aws:iam::1:role/payments-s3","unrelated":"x"}}},
		{"metadata":{"namespace":"default","name":"default"}}]}`,

	"aws iam list-roles --output json": `{"Roles":[
		{"RoleName":"payments-s3","Arn":"arn:aws:iam::1:role/payments-s3","AssumeRolePolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow",
			"Principal":{"Federated":"arn:aws:iam::1:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/ABC"},"Action":"sts:AssumeRoleWithWebIdentity",
			"Condition":{"StringEquals":{"oidc.eks.us-east-1.amazonaws.com/id/ABC:sub":"system:serviceaccount:payments:api","oidc.eks.us-east-1.amazonaws.com/id/ABC:aud":"sts.amazonaws.com"}}}]}},
		{"RoleName":"ec2-role","Arn":"arn:aws:iam::1:role/ec2-role","AssumeRolePolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}}]}`,

	"aws iam list-attached-role-policies --role-name payments-s3 --output json": `{"AttachedPolicies":[
		{"PolicyName":"AmazonS3ReadOnlyAccess","PolicyArn":"arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"}]}`,
	"aws iam get-policy --policy-arn arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess --output json": `{"Policy":{"DefaultVersionId":"v3"}}`,
	"aws iam get-policy-version --policy-arn arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess --version-id v3 --output json": `{"PolicyVersion":{
		"Document":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:Get*","s3:List*"],"Resource":"*"}]}}}`,
	"aws iam list-role-policies --role-name payments-s3 --output json": `{"PolicyNames":["assume-any"]}`,
	"aws iam get-role-policy --role-name payments-s3 --policy-name assume-any --output json": `{"PolicyDocument":{"Version":"2012-10-17",
		"Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"arn:aws:iam::1:role/*"}}}`,

	"aws iam list-open-id-connect-providers --output json": `{"OpenIDConnectProviderList":[{"Arn":"arn:aws:iam::1:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/ABC"}]}`,
	"aws iam get-open-id-connect-provider --open-id-connect-provider-arn arn:aws:iam::1:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/ABC --output json": `{
		"Url":"oidc.eks.us-east-1.amazonaws.com/id/ABC","ClientIDList":["sts.amazonaws.com"],"ThumbprintList":["x"],"Tags":[]}`,

	"gcloud iam workload-identity-pools list --location=global --project acme --format=json": `[{"name":"projects/123/locations/global/workloadIdentityPools/eks"}]`,
	"gcloud iam workload-identity-pools providers list --workload-identity-pool=eks --location=global --project acme --format=json": `[
		{"name":"projects/123/locations/global/workloadIdentityPools/eks/providers/prod","attributeMapping":{"google.subject":"assertion.sub"},
		 "oidc":{"issuerUri":"` + issuer + `"}}]`,
	"gcloud iam service-accounts list --project acme --format=json": `[{"email":"bq@acme.iam.gserviceaccount.com"},{"email":"plain@acme.iam.gserviceaccount.com"}]`,
	"gcloud iam service-accounts get-iam-policy bq@acme.iam.gserviceaccount.com --project acme --format=json": `{"bindings":[{"role":"roles/iam.workloadIdentityUser",
		"members":["principalSet://iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/eks/*"]}]}`,
	"gcloud iam service-accounts get-iam-policy plain@acme.iam.gserviceaccount.com --project acme --format=json": `{"bindings":[{"role":"roles/viewer","members":["user:a@b.c"]}]}`,

	"gcloud projects get-iam-policy acme --format=json": `{"bindings":[
		{"role":"roles/bigquery.dataViewer","members":["serviceAccount:bq@acme.iam.gserviceaccount.com"]},
		{"role":"projects/acme/roles/keyMaker","members":["serviceAccount:bq@acme.iam.gserviceaccount.com"]}]}`,
	"gcloud iam roles describe keyMaker --project acme --format=json": `{"includedPermissions":["iam.serviceAccountKeys.create","iam.serviceAccounts.list"]}`,

	"kubectl --context prod -n spire-server exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server entry show -output json": `{"entries":[
		{"id":"e1","spiffe_id":{"trust_domain":"example.org","path":"/ns/payments/sa/api"},
		 "parent_id":{"trust_domain":"example.org","path":"/spire/agent/k8s_psat/prod/n1"},
		 "selectors":[{"type":"k8s","value":"ns:payments"},{"type":"k8s","value":"sa:api"}]}]}`,

	"az identity list --subscription sub1 -o json": `[{"name":"kv-reader","resourceGroup":"rg","clientId":"cid-1","principalId":"oid-1"},{"name":"unused","resourceGroup":"rg","clientId":"cid-2"}]`,
	"az identity federated-credential list --identity-name kv-reader --resource-group rg --subscription sub1 -o json": `[
		{"name":"eks","issuer":"` + issuer + `","subject":"system:serviceaccount:payments:api","audiences":["api://AzureADTokenExchange"]}]`,
	"az identity federated-credential list --identity-name unused --resource-group rg --subscription sub1 -o json": `[]`,
	"az identity list --subscription sub2 -o json":                                                                 `[]`,
	"az identity list --subscription other -o json":                                                                `[]`,
	"az account show --subscription sub1 -o json":                                                                  `{"tenantId":"t1"}`,
	"az account show --subscription sub2 -o json":                                                                  `{"tenantId":"t1"}`,
	"az account show --subscription other -o json":                                                                 `{"tenantId":"t2"}`,
	"az account show -o json":                                                                                      `{"tenantId":"t1"}`,
	"az ad app list --all --query [].{appId:appId,displayName:displayName} -o json":                                `[{"appId":"app-1","displayName":"deployer"}]`,
	"az role assignment list --all --include-inherited --subscription sub1 -o json": `[
		{"principalId":"oid-1","roleDefinitionName":"Key Vault Secrets User","roleDefinitionId":"/providers/Microsoft.Authorization/roleDefinitions/4633458b","scope":"/subscriptions/sub1/resourceGroups/rg"},
		{"principalId":"oid-app","roleDefinitionName":"Deployer","roleDefinitionId":"/subscriptions/sub1/providers/Microsoft.Authorization/roleDefinitions/c0ffee","scope":"/subscriptions/sub1"}]`,
	"az role assignment list --all --include-inherited --subscription sub2 -o json":  `[]`,
	"az role assignment list --all --include-inherited --subscription other -o json": `[]`,
	"az role definition list --custom-role-only true --subscription sub1 -o json": `[{"name":"c0ffee","roleName":"Deployer",
		"permissions":[{"actions":["Microsoft.Authorization/*"],"notActions":[],"dataActions":[],"notDataActions":[]}]}]`,
	"az role definition list --custom-role-only true --subscription sub2 -o json":  `[]`,
	"az role definition list --custom-role-only true --subscription other -o json": `[]`,
	"az ad sp list --filter appId eq 'app-1' --query [].id -o json":                `["oid-app"]`,
	"az ad app federated-credential list --id app-1 -o json": `[
		{"name":"gh","issuer":"https://token.actions.githubusercontent.com","subject":"repo:acme/app:ref:refs/heads/main","audiences":["api://AzureADTokenExchange"]}]`,
}

func fakeRun(_ context.Context, name string, args ...string) ([]byte, error) {
	key := name + " " + strings.Join(args, " ")
	if out, ok := fakeCLI[key]; ok {
		return []byte(out), nil
	}
	return nil, fmt.Errorf("unexpected command: %s", key)
}

func TestCollectAndGraph(t *testing.T) {
	dir := t.TempDir()
	man, err := Collect(context.Background(), Options{
		Out: dir, K8sContexts: []string{"prod"}, AWSProfiles: []string{""},
		GCPProjects: []string{"acme"}, AzureSubscriptions: []string{"sub1"}, Run: fakeRun,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := len(man.Principals); got != 3 {
		t.Errorf("principals: got %d want 3 (non-federated ones skipped): %+v", got, man.Principals)
	}

	var files snapshot.Files
	if err := files.Discover(dir); err != nil {
		t.Fatal(err)
	}
	snap, err := snapshot.Load(files)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Clusters) != 1 || snap.Clusters[0].Issuer != issuer {
		t.Fatalf("cluster not loaded: %+v", snap.Clusters)
	}
	if len(snap.AWSProviders) != 1 || snap.AWSProviders[0].ARN != "arn:aws:iam::1:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/ABC" ||
		len(snap.AWSProviders[0].ClientIDList) != 1 {
		t.Errorf("OIDC provider not collected: %+v", snap.AWSProviders)
	}
	if ann := snap.Clusters[0].ServiceAccounts[0].Annotations; len(ann) != 1 {
		t.Errorf("only federation annotations should be kept: %v", ann)
	}

	g := snap.Graph()
	api := snapshot.SAID("prod", "payments", "api")
	reach := map[string]string{}
	for _, e := range g.Out(api) {
		reach[e.To] = e.Verdict
	}
	for _, want := range []string{"aws:payments-s3", "gcp:bq@acme.iam.gserviceaccount.com", "azure:kv-reader"} {
		if reach[want] != string(fed.Allowed) {
			t.Errorf("payments/api should reach %s, got %v", want, reach)
		}
	}

	// default/default only reaches the pool-wide GCP grant.
	def := g.Out(snapshot.SAID("prod", "default", "default"))
	if len(def) != 1 || def[0].To != "gcp:bq@acme.iam.gserviceaccount.com" {
		t.Errorf("default SA edges: %+v", def)
	}

	who := g.In("gcp:bq@acme.iam.gserviceaccount.com")
	if len(who) != 2 {
		t.Errorf("who-can bq: want 2 SAs, got %+v", who)
	}

	// Permissions give each principal its impact.
	imp := snap.Impacts()
	for node, want := range map[string]string{
		"aws:payments-s3":                     "privesc", // sts:AssumeRole on role/*, over s3:Get* on *
		"gcp:bq@acme.iam.gserviceaccount.com": "privesc", // custom role with iam.serviceAccountKeys.create
		"azure:kv-reader":                     "data",    // Key Vault Secrets User
	} {
		if got := imp[node].Tier.String(); got != want {
			t.Errorf("impact of %s: got %s want %s (%+v)", node, got, want, imp[node])
		}
	}
	if n := g.Nodes["azure:kv-reader"]; n.Attrs["impact"] != "data" || !strings.Contains(n.Attrs["permissions"], "Key Vault Secrets User") {
		t.Errorf("graph node should carry the impact: %+v", n)
	}
}

func TestCollectSkipPermissions(t *testing.T) {
	dir := t.TempDir()
	_, err := Collect(context.Background(), Options{
		Out: dir, AWSProfiles: []string{""}, GCPProjects: []string{"acme"}, AzureSubscriptions: []string{"sub1"},
		SkipPermissions: true, Run: fakeRun,
	})
	if err != nil {
		t.Fatal(err)
	}
	var files snapshot.Files
	_ = files.Discover(dir)
	if n := len(files.AWSPermissions) + len(files.GCPPermissions) + len(files.AzurePermissions); n != 0 {
		t.Errorf("permissions collected with SkipPermissions: %+v", files)
	}
}

func TestCollectContinuesOnError(t *testing.T) {
	dir := t.TempDir()
	_, err := Collect(context.Background(), Options{
		Out: dir, K8sContexts: []string{"missing"}, AzureSubscriptions: []string{"sub1"}, Run: fakeRun,
	})
	if err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("expected error for missing context, got %v", err)
	}
	var files snapshot.Files
	_ = files.Discover(dir)
	if len(files.Azure) != 1 {
		t.Errorf("azure should still be collected after k8s failure: %+v", files)
	}
}

func TestCollectSPIRE(t *testing.T) {
	dir := t.TempDir()
	_, err := Collect(context.Background(), Options{
		Out: dir, K8sContexts: []string{"prod"}, Run: fakeRun,
		SPIRE: []SPIRETarget{{Context: "prod", Issuer: "https://oidc.spire.example.org"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var files snapshot.Files
	_ = files.Discover(dir)
	snap, err := snapshot.Load(files)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.SPIRE) != 1 || len(snap.SPIRE[0].Entries) != 1 || snap.SPIRE[0].Clusters[0] != "prod" {
		t.Fatalf("SPIRE snapshot: %+v", snap.SPIRE)
	}
	g := snap.Graph()
	in := g.In("spiffe://example.org/ns/payments/sa/api")
	if len(in) != 1 || in[0].From != snapshot.SAID("prod", "payments", "api") {
		t.Errorf("payments/api should attest as its SPIFFE ID: %+v", in)
	}
}

func TestCollectSPIRERequiresIssuer(t *testing.T) {
	_, err := Collect(context.Background(), Options{
		Out: t.TempDir(), Run: fakeRun, SPIRE: []SPIRETarget{{Context: "prod"}},
	})
	if err == nil || !strings.Contains(err.Error(), "issuer is required") {
		t.Errorf("want issuer error, got %v", err)
	}
}

// spire-controller-manager entries select only k8s:pod-uid: collect
// resolves the UIDs through the pods of the attested cluster.
func TestCollectSPIREPodUIDs(t *testing.T) {
	dir := t.TempDir()
	_, err := Collect(context.Background(), Options{
		Out: dir, K8sContexts: []string{"cm"}, Run: fakeRun,
		SPIRE: []SPIRETarget{{Context: "cm", Issuer: "https://oidc.spire.example.org"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var files snapshot.Files
	_ = files.Discover(dir)
	snap, err := snapshot.Load(files)
	if err != nil {
		t.Fatal(err)
	}
	if pods := snap.SPIRE[0].Pods; len(pods) != 3 || pods["u1"].ServiceAccount != "api" || pods["u1"].Cluster != "cm" {
		t.Fatalf("pods: %+v", pods)
	}
	g := snap.Graph()
	in := g.In("spiffe://example.org/ns/payments/sa/api")
	if len(in) != 1 || in[0].From != snapshot.SAID("cm", "payments", "api") || in[0].Verdict != "ALLOWED" {
		t.Errorf("payments/api should attest exactly as its SPIFFE ID: %+v", in)
	}
	if in := g.In("spiffe://example.org/ns/batch"); len(in) != 2 {
		t.Errorf("both batch SAs get the namespace ID: %+v", in)
	}
	if in := g.In("spiffe://example.org/ns/payments/sa/gone"); len(in) != 0 {
		t.Errorf("entry of a deleted pod selects nothing: %+v", in)
	}
	if out := g.Out(snapshot.SAID("cm", "batch", "a")); len(out) != 1 {
		t.Errorf("batch/a must only reach its own pod's ID: %+v", out)
	}
}

// az ad reads the active account's tenant: apps are collected once per tenant,
// and skipped (with an error) for a subscription in another tenant.
func TestCollectAzureAppsPerTenant(t *testing.T) {
	dir := t.TempDir()
	man, err := Collect(context.Background(), Options{
		Out: dir, AzureSubscriptions: []string{"sub1", "sub2", "other"}, AzureApps: true, Run: fakeRun,
	})
	if err == nil || !strings.Contains(err.Error(), "tenant t2") {
		t.Errorf("want an error for the subscription in another tenant, got %v", err)
	}
	apps := 0
	for _, p := range man.Principals {
		if p.ID == "app-1" {
			apps++
		}
	}
	if apps != 1 {
		t.Errorf("app registration collected %d times, want once: %+v", apps, man.Principals)
	}

	var files snapshot.Files
	_ = files.Discover(dir)
	snap, _ := snapshot.Load(files)
	// The custom role grants Microsoft.Authorization/*: roleAssignments/write.
	if im := snap.Impacts()["azure:app-deployer"]; im.Tier.String() != "privesc" {
		t.Errorf("app impact through its service principal: %+v", im)
	}
}
