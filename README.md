# federa

**What can this workload become, across clouds?**

`federa` maps workload identity federation (Kubernetes ServiceAccounts, SPIFFE IDs,
CI OIDC tokens) to the cloud principals they can assume in **AWS, GCP and Azure**,
and flags over-trusted federation.

![Five service accounts from two clusters can become a GCP admin with a token minted for AWS](docs/img/who-can-analytics-admin.png)

*`federa graph testdata -principal analytics-admin`: five service accounts, one of
them in the dev cluster, can become a GCP admin by requesting a token with the AWS
audience. Red edges are cross-cloud token replay.*

Status: v0.2.2. Verdicts are checked against real AWS STS, Entra ID and Google STS token exchanges (`scripts/cloud-lab.sh`). Live collection through the cloud CLIs, SPIRE support, graph queries, SARIF / PolicyReport / Mermaid output, Kyverno policy generation, impact ranking from collected cloud permissions.

![federa who-can and federa impact on the sample snapshot](docs/img/demo.gif)

## Install

```sh
go install github.com/vmsilvamolina/federa/cmd/federa@latest
```

Or with Homebrew:

```sh
brew install vmsilvamolina/tap/federa
```

Or download a binary from the [releases page](https://github.com/vmsilvamolina/federa/releases) (Linux, macOS, Windows; amd64 and arm64).
`collect` uses the CLIs you already have (`kubectl`, `aws`, `gcloud`, `az`); every
other command works offline on a snapshot.

## Quick start

```sh
go build -o bin/federa ./cmd/federa

# 1. Snapshot live config (read-only; uses your kubectl/aws/gcloud/az auth)
bin/federa collect -out snap/ \
  --context eks-prod --aws-profile default \
  --gcp-project acme-prod --azure-subscription acme-prod \
  --spire-context eks-prod --spire-issuer https://oidc-discovery.acme.example

# 2. Findings across all clouds
bin/federa scan snap/

# 3. Graph queries
bin/federa can-become snap/ -sa payments/api
bin/federa can-become snap/ -sa spiffe://acme.example/ns/payments/sa/api
bin/federa who-can    snap/ -principal gcp:analytics-admin

# 4. Impact: what each principal can do, and who can become it
bin/federa impact snap/

# Try it on the sample data
bin/federa scan testdata
bin/federa who-can testdata -principal gcp:analytics-admin
bin/federa impact testdata

# Test one token (minted for AWS) against every cloud
bin/federa scan testdata \
  -sub system:serviceaccount:payments:api \
  -issuer https://oidc.eks.us-east-1.amazonaws.com/id/ABC \
  -aud sts.amazonaws.com
```

The last query shows the cross-cloud problem: a token minted **for AWS**
(`aud=sts.amazonaws.com`) is also accepted by a GCP WIF provider and an Entra
federated credential, so it opens principals in all three clouds.

## Commands

| Command | What it does |
|---------|--------------|
| `collect` | Runs read-only `kubectl`, `aws`, `gcloud`, `az` commands and writes a snapshot directory. Only federated principals are kept. Failures in one source don't stop the others; they're recorded in `_meta/manifest.json`. |
| `scan` | Findings for every principal. With `-sub` (+ `-issuer`, `-aud`) tests one token against every cloud. |
| `can-become` | Every cloud principal a Kubernetes service account (or SPIFFE ID) can become, directly or through its SPIFFE ID. |
| `who-can` | Every SPIFFE ID and Kubernetes service account that can become a cloud principal. |
| `impact` | What each federated principal is allowed to do (admin, privesc, data, limited), and how many workloads can become it. `-min` sets the lowest impact listed (default `data`). |
| `graph` | Renders the identity graph as Mermaid, Graphviz DOT or JSON; `-sa` / `-principal` focus it on paths from / to some nodes. |
| `policy` | Generates Kyverno `ValidatingPolicy` resources that keep the findings from coming back. |

`can-become` and `who-can` test **every audience** some trust accepts, not only the
cloud default: anyone who can create a pod with a service account can request a
projected token for any audience. The `AUDIENCES` column shows which ones work.

## Impact

A federation finding matters as much as what the principal can do. `collect`
also reads the permissions of every federated principal, and federa ranks
each one:

| Impact | Meaning | AWS | GCP | Azure |
|--------|---------|-----|-----|-------|
| `admin` | Can change every resource in its scope | `*` on `*`; `NotAction` on `*` (PowerUserAccess) | `roles/owner`, `roles/editor` | Owner, Contributor; custom role with `*` |
| `privesc` | Can grant itself other permissions or identities | `iam:PassRole`, `iam:Put*Policy`, `iam:Attach*Policy`, `iam:CreatePolicyVersion`, `iam:UpdateAssumeRolePolicy`, `sts:AssumeRole`, ... on all resources of a type | `projectIamAdmin`, `securityAdmin`, `serviceAccountTokenCreator`, `serviceAccountUser`, ...; custom roles with `setIamPolicy`, `actAs`, `getAccessToken`, `serviceAccountKeys.create`, ... | User Access Administrator, RBAC Administrator, Managed Identity Contributor / Operator, Virtual Machine Contributor; custom roles with `roleAssignments/write`, `federatedIdentityCredentials/write`, ... |
| `data` | Reads secrets, keys or data across a scope | `secretsmanager:GetSecretValue`, `ssm:GetParameter*`, `kms:Decrypt`, `s3:GetObject`, `dynamodb:Scan` on all resources of a type | Secret Manager, Cloud KMS, Cloud Storage and BigQuery data roles | Key Vault and Storage data roles, Storage Account Contributor |
| `limited` | Anything else | | | |
| `none` | No permissions | | | |

```console
$ federa impact testdata
IMPACT   PRINCIPAL            REACHABLE FROM                  PERMISSIONS
admin    aws:wildcard-role    5 service accounts              AdministratorAccess: allows * on *
admin    azure:legacy-app     5 service accounts              Contributor on subscription acme-prod
admin    gcp:analytics-admin  5 service accounts              roles/editor on project acme
privesc  aws:ci-deployer      -                               inline deploy-lambda: allows iam:PassRole on *
data     azure:payments-kv    2 service accounts              Key Vault Secrets User on vaults/payments-kv (resource group payments)
data     gcp:infra-gcs        1 service account, 1 SPIFFE ID  roles/storage.objectAdmin on project acme
data     gcp:payments-bq      2 service accounts              roles/bigquery.dataViewer on project acme
```

`can-become` shows the impact of each principal (`IMPACT` column), `graph`
writes it under the principal's name, and FED010 flags every federated principal
with `admin` or `privesc` impact, as critical when its trust is also weak
(FED001, FED002, FED007).

The impact is what the principal's own permissions allow, as far as the
snapshot shows them. Not seen: AWS permissions boundaries, SCPs and resource
policies (which can only narrow or widen it per resource); GCP roles inherited
from folders and the organization, and grants on single resources; Azure
assignments outside the collected subscriptions, and Entra ID directory roles
or Microsoft Graph permissions of app registrations. Grants on named resources
(one bucket, one vault) count as `limited` or `data`, never `admin`.

## Output formats

| Command | `-o` | Use |
|---------|------|-----|
| `scan` | `table` (default), `json` | humans, scripts |
| `scan` | `sarif` | GitHub code scanning and other SARIF 2.1.0 consumers. Rules carry `security-severity`; results carry a stable fingerprint and point to the snapshot file. |
| `scan` | `policyreport` | `wgpolicyk8s.io/v1alpha2` `ClusterPolicyReport` for Kyverno / Policy Reporter dashboards (`kubectl apply -f -`). FED005 results reference the ServiceAccount. Cloud findings have no Kubernetes resource, so their message starts with `cloud:principal` and `properties.resultID` carries the fingerprint (Policy Reporter otherwise merges results with the same message). |
| `graph` | `mermaid` (default), `dot`, `json` | Diagrams. Solid edges are `ALLOWED`, dotted/dashed are `CONDITIONAL`. Red edges labelled `<Cloud> token` only work with another cloud's audience (cross-cloud replay); other non-default audiences are labelled `aud ...`. Principals and SPIFFE IDs with high/critical findings are highlighted. |

`scripts/render-examples.sh` regenerates the images in `docs/img` (needs `dot` and `mmdc`).

`scan -exit-zero` keeps exit code 0 with findings, so CI can upload the report.
See [docs/examples/github-actions.yml](docs/examples/github-actions.yml).

```sh
bin/federa scan snap/ -o policyreport | kubectl apply -f -
bin/federa graph snap/ -principal gcp:analytics-admin > graph.mmd
bin/federa graph snap/ -sa payments/api -o dot | dot -Tsvg > graph.svg
```

Example (`federa graph testdata -principal infra-gcs -principal spiffe-ledger`):

```mermaid
flowchart LR
  subgraph k8s_eks_prod["cluster eks-prod"]
    n3["kube-system/coredns"]
    n4["payments/api"]
  end
  subgraph spiffe["SPIFFE"]
    n5["spiffe://acme.example/ns/kube-system"]
    n6["spiffe://acme.example/ns/payments/sa/api"]
  end
  subgraph aws["AWS"]
    n1["spiffe-ledger"]
  end
  subgraph gcp["GCP"]
    n2["infra-gcs"]
  end
  n3 -->|"SPIRE"| n5
  n4 -->|"SPIRE"| n6
  n5 --> n2
  n6 --> n1
  classDef risky fill:#fde2e2,stroke:#c0392b,stroke-width:2px,color:#000
  class n5 risky
```

## Kyverno policies

`federa policy snap/` turns the snapshot into Kyverno `ValidatingPolicy`
resources (`policies.kyverno.io/v1`, CEL; Kyverno 1.20 no longer executes
`kyverno.io/v1` ClusterPolicies). Default mode is `Audit` (violations go to
PolicyReports); `-mode Enforce` denies at admission.

| Policy | Prevents | How |
|--------|----------|-----|
| `federa-block-overtrusted-principals` | Binding new workloads to a principal whose trust is too broad | Rejects ServiceAccounts annotated (IRSA, GKE, Azure WI) with a principal that has `-block` findings (default `FED001,FED002`: defects in its own trust). |
| `federa-trusted-annotations-<cluster>` | FED005: annotations that the principal's trust does not accept | Embeds, per cluster, which principals trust each `namespace/serviceaccount` with the default audience; any other annotation value is rejected. |
| `federa-spiffeid-per-serviceaccount` | FED009 at the source | Rejects `ClusterSPIFFEID`s whose template lacks `.PodSpec.ServiceAccountName` and that have no `podSelector`. Generated when the snapshot has SPIRE data, together with the ClusterRole `federa:kyverno:clusterspiffeids`, which lets Kyverno read ClusterSPIFFEIDs (aggregated into its controller roles). |

```sh
bin/federa policy snap/ -cluster eks-prod > federa-policies.yaml   # review, commit to GitOps
kubectl apply -f federa-policies.yaml
```

Notes:

- Exact principal IDs (role ARNs, SA emails, Azure client IDs) come from the
  `collect` manifest. Without it AWS roles are matched by name in any account,
  and Azure annotations cannot be checked (federa warns).
- The allowlist reflects the snapshot: ServiceAccounts created later are not in
  it. Regenerate after cloud trust changes, and start in `Audit`.
- Blocking on `FED006` (blast radius) is opt-in (`-block FED001,FED002,FED006`):
  it is often caused by something else (e.g. a shared issuer), and blocking
  would reject the principal's legitimate users.
- `-block FED001,FED002,FED010` also rejects new ServiceAccounts bound to a
  principal with `admin` or `privesc` impact (needs `*/permissions/`), so
  binding a workload to an admin role needs an explicit exception.
- The ClusterRole is emitted before the policies on purpose: Kyverno checks
  its permissions once, when a policy is created, so a policy applied before
  the role stays not-ready until it is recreated.
- `internal/policy/kyverno_cli_test.go` checks every admission decision against
  `testdata/kyverno/resources.yaml` with the real `kyverno` CLI.
- `scripts/e2e-kind.sh` runs the same checks in a real cluster: kind, Kyverno
  1.20 via Helm, the ClusterSPIFFEID CRD, policies in `Enforce` mode. It uses
  its own kubeconfig and Helm cache and deletes the cluster at the end
  (`KEEP=1` to keep it).

## SPIFFE / SPIRE

With SPIRE's OIDC Discovery Provider, workloads present JWT-SVIDs
(`sub=spiffe://td/...`) to cloud federation. federa adds a SPIFFE layer to the graph:

```
ServiceAccount --attests-as--> SPIFFE ID --can-assume--> cloud principal
```

- `attests-as` comes from registration entry selectors (`k8s:ns`, `k8s:sa`). Entries
  with extra selectors (pod labels, image...) give `CONDITIONAL` paths. Node entries
  and non-Kubernetes entries are ignored for SA matching.
- spire-controller-manager (what the SPIRE Helm charts install) registers one entry
  per pod, selected only by `k8s:pod-uid`. `collect` resolves those UIDs to the pod's
  cluster, namespace and service account by listing pods in the attested clusters,
  and stores the map under `"pods"`. An entry whose pod is gone selects nothing.
  With per-pod entries, FED009 fires when one SPIFFE ID is given to pods of more than
  one service account (a `ClusterSPIFFEID` template without
  `.PodSpec.ServiceAccountName`).
- The `THROUGH` column of `can-become` / `who-can` shows the SPIFFE ID in the path.
- A SPIRE snapshot needs the issuer URL (not stored in SPIRE entries) and the kube
  contexts the server attests (`--spire-cluster`, default `--spire-context`).

Snapshot file `spire/<name>.json`:

```json
{"name": "mesh", "issuer": "https://oidc-discovery.acme.example", "clusters": ["eks-prod"],
 "entries": [ ...output of 'spire-server entry show -output json'... ],
 "pods": {"<pod uid>": {"cluster": "eks-prod", "namespace": "payments", "serviceAccount": "api"}}}
```

### What `collect` runs

| Source | Commands |
|--------|----------|
| Kubernetes | `kubectl get --raw /.well-known/openid-configuration`, `kubectl get serviceaccounts -A` |
| AWS | `aws iam list-roles`, `aws iam list-open-id-connect-providers` / `get-open-id-connect-provider` (IAM `ListRoles`, `ListOpenIDConnectProviders`, `GetOpenIDConnectProvider`). Permissions, per federated role: `list-attached-role-policies`, `get-policy` / `get-policy-version`, `list-role-policies` / `get-role-policy` |
| GCP | `gcloud iam workload-identity-pools list` / `providers list`, `gcloud iam service-accounts list` / `get-iam-policy`. Permissions: `gcloud projects get-iam-policy`, `gcloud iam roles describe` for the custom roles it binds |
| Azure | `az identity list`, `az identity federated-credential list`; with `--azure-apps`: `az ad app list`, `az ad app federated-credential list`, once per tenant. `az ad` uses the tenant of the active az account, so apps are skipped (with an error) for a subscription in another tenant: `az account set` to it first. Permissions: `az role assignment list --all --include-inherited`, `az role definition list --custom-role-only true`, and `az ad sp list` for the service principal of each app |
| SPIRE | `kubectl exec <spire-server pod> -- spire-server entry show -output json`; with per-pod entries, `kubectl get pods -A` on each attested cluster. Pod `spire-server-0`, container `spire-server`; the namespace is found with `kubectl get pods -A --field-selector metadata.name=spire-server-0` (`spire-mgmt` in the hardened chart quickstart), else `spire-server` |

`-permissions=false` skips the permission commands; the impact is then unknown.
The cloud permissions all fit in the read-only roles: AWS `SecurityAudit`, GCP
`roles/iam.securityReviewer`, Azure `Reader`.

For Kubernetes, the only permission `collect` needs is `list serviceaccounts`
cluster-wide (SPIRE also needs `list pods` and `create pods/exec` in the
spire-server namespace). Any service account can read the discovery document through the
default `system:service-account-issuer-discovery` binding:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: federa-reader}
rules:
- apiGroups: [""]
  resources: [serviceaccounts]
  verbs: [list]
```

## Inputs

| Flag | Cloud | Export with |
|------|-------|-------------|
| `--aws F` | AWS | `aws iam get-role --role-name R` (or the raw / URL-encoded trust policy) |
| `DIR/aws/providers/` | AWS | `aws iam get-open-id-connect-provider --open-id-connect-provider-arn A` plus `"Arn": A`; optional |
| `--gcp F` | GCP | `gcloud iam service-accounts get-iam-policy SA --format=json` |
| `--gcp-provider F` | GCP | `gcloud iam workload-identity-pools providers list --workload-identity-pool=P --location=global --format=json` |
| `--azure F` | Azure | `az identity federated-credential list` / `az ad app federated-credential list` |
| `--k8s F` | Kubernetes | cluster file as written by `collect` (`name`, `issuer`, `serviceAccounts`) |
| `--spire F` | SPIRE | SPIRE file (`name`, `issuer`, `clusters`, `entries`) |
| `DIR/aws/permissions/` | AWS | `{"role": R, "policies": [{"name", "arn", "document"}]}`: the role's managed (`arn` set) and inline policies; optional |
| `DIR/gcp/permissions/` | GCP | `{"project": P, "policy": <gcloud projects get-iam-policy P>, "customRoles": {"projects/P/roles/X": [permissions]}}`; optional |
| `DIR/azure/permissions/` | Azure | `{"subscription": S, "assignments": <az role assignment list>, "customRoles": <az role definition list>}`; principals are matched by the `objectId` in `_meta/manifest.json`; optional |
| `DIR` | all | folder with `k8s/`, `spire/`, `aws/`, `aws/providers/`, `gcp/`, `gcp/providers/`, `azure/`, `*/permissions/` |

The principal name is the file name without the extension.

## Checks

| ID | Severity | AWS | GCP | Azure |
|----|----------|-----|-----|-------|
| FED001 | critical | no `sub` condition | pool-wide grant + provider without `attributeCondition`; multi-tenant issuer (GitHub, GitLab, TFC) without condition | flexible credential expression without `sub` |
| FED002 | high | `StringLike` wildcard `sub` | `principalSet` for the whole pool or a GKE namespace | `matches` wildcard on `sub` |
| FED003 | medium | no `aud` condition, and the OIDC provider accepts more than one audience (or was not collected) | — (GCP checks the audience by default) | — (audience is required) |
| FED007 | medium | accepts another cloud's audience, through the `aud` condition or, without one, the provider's client IDs | `allowedAudiences` contains another cloud's audience | `audiences` contains another cloud's audience |

Graph checks (need cluster snapshots in `k8s/` or SPIRE snapshots in `spire/`; all clouds):

| ID | Severity | Rule |
|----|----------|------|
| FED004 | high | Several clusters share one issuer: a dev token is accepted wherever prod is trusted |
| FED005 | medium | SA annotation (`eks.amazonaws.com/role-arn`, `iam.gke.io/gcp-service-account`, `azure.workload.identity/client-id`) points to a principal whose trust does not accept the SA with the default audience, or to a principal missing from an AWS account / GCP project that was collected (deleted, or not federated): broken or stale |
| FED006 | high | Principal reachable from more than `-blast-radius` SAs (default 5) or from more than one namespace |
| FED008 | medium | Trusted issuer matches no collected cluster or SPIRE server (and is not a known CI issuer or a cloud identity provider such as Entra ID, which Azure AI Foundry agent identities trust): uncollected source, or a dangling trust to a deleted cluster |
| FED009 | high | SPIRE entry gives a SPIFFE ID to every SA of a namespace (no `k8s:sa` or pod selector), and that ID can become cloud principals |

Impact check (needs `*/permissions/`):

| ID | Severity | Rule |
|----|----------|------|
| FED010 | high; critical with FED001, FED002 or FED007 on the same principal | Federated principal with `admin` or `privesc` impact: whoever can become it controls its scope |

AWS STS rejects a token whose `aud` is not one of the OIDC provider's client IDs
before it reads the trust policy. With `aws/providers/` in the snapshot, federa
applies that check too; without it, a role with no `aud` condition is assumed to
accept any audience.

FED008 is only as good as collection coverage: collect every cluster before acting on it.
Azure client IDs in FED005 are resolved through `_meta/manifest.json`, so they need a `collect` snapshot.

Verdicts for `-sub`: `ALLOWED`, `CONDITIONAL` (depends on CEL, IAM conditions or
extra claims federa does not evaluate), `DENIED` (shown with `-all`).

Exit codes: `0` clean, `3` findings, `1` error, `2` usage.

Design and roadmap: [docs/design.md](docs/design.md).

## Development

```sh
make build   # bin/federa with version info
make test    # unit tests; policy admission tests run when the kyverno CLI is installed
make lint    # gofmt + go vet
make demo    # cross-cloud demo on testdata
make images  # regenerate docs/img (needs dot and mmdc)
make demo-gif  # re-record docs/img/demo.gif (needs vhs)
make e2e     # real-cluster tests in kind (needs docker, kind, kubectl, helm)
```

`make e2e` runs three scripts. Each creates its own kind cluster, kubeconfig
and Helm cache under `dist/`, and deletes the cluster at the end (`KEEP=1`
keeps it):

- `scripts/e2e-kind.sh`: generated policies in `Enforce` mode, 10 admission
  decisions.
- `scripts/e2e-collect.sh`: `collect` as a least-privilege service account,
  `scan` against the cloud fixtures, the ClusterPolicyReport in Policy
  Reporter, and Kyverno background scans in `Audit` mode.
- `scripts/e2e-spire.sh`: SPIRE from the hardened Helm chart (server, agent,
  spire-controller-manager, OIDC Discovery Provider); JWT-SVID claims, the
  discovery document, `collect` with per-pod entries, SPIFFE paths and FED009.

`scripts/cloud-lab.sh` checks the predictions against the real clouds. It
publishes an OIDC issuer (discovery document and JWKS) in a public S3 bucket,
starts a kind cluster with that issuer, and creates IAM roles, Entra managed
identities, an Entra app registration and, in a new GCP project, Workload Identity pools and service
accounts that trust it. Their permissions only reach the lab itself (an
inline policy on the issuer bucket, `iam:PassRole` limited to a service that
does not exist, roles on the lab resource group and project), so `test` can
check `impact` too. `test` runs `collect`
and `scan`, then mints a token for every service account and audience and
exchanges it with AWS STS, Entra ID and Google STS (then impersonates the
service account), comparing each result with
`can-become`. `spire` does the same for JWT-SVIDs of an existing SPIRE server.

```sh
scripts/cloud-lab.sh up      # AWS_PROFILE_LAB, AZ_SUB select the accounts; GCP_LAB=0 skips GCP
scripts/cloud-lab.sh test
scripts/cloud-lab.sh down    # deletes everything it created
```

Performance, on an Apple Silicon laptop with snapshots from
`scripts/gen-synthetic.py`:

| Service accounts | Clusters | Cloud principals | SPIRE entries | `scan` | Memory |
|---|---|---|---|---|---|
| 3,000 | 3 | 160 | 3,000 | 0.1 s | 17 MB |
| 9,000 | 3 | 500 | 9,000 | 0.9 s | 36 MB |
| 20,000 | 5 | 1,600 | 20,000 | 3.8 s | 69 MB |
| 50,000 | 10 | 3,000 | 50,000 | 8.6 s | 147 MB |

`internal/snapshot/perf_test.go` profiles a large snapshot (see its comment).

Releases are built by GoReleaser on `v*` tags (`.goreleaser.yaml`,
`.github/workflows/release.yml`).

## License

Apache License 2.0. See [LICENSE](LICENSE).
