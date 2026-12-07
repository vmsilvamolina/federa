# federa

**What can this workload become, across clouds?**

`federa` maps workload identity federation (Kubernetes ServiceAccounts, SPIFFE IDs,
CI OIDC tokens) to the cloud principals they can assume in **AWS, GCP and Azure**,
and flags over-trusted federation.

Status: v0.2. Live collection through the cloud CLIs + offline analysis and graph queries.

## Quick start

```sh
go build -o bin/federa ./cmd/federa

# 1. Snapshot live config (read-only; uses your kubectl/aws/gcloud/az auth)
bin/federa collect -out snap/ \
  --context eks-prod --aws-profile default \
  --gcp-project acme-prod --azure-subscription acme-prod

# 2. Findings across all clouds
bin/federa scan snap/

# 3. Graph queries
bin/federa can-become snap/ -sa payments/api
bin/federa who-can    snap/ -principal gcp:analytics-admin

# Try it on the sample data
bin/federa scan testdata
bin/federa who-can testdata -principal gcp:analytics-admin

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
| `can-become` | Every cloud principal a Kubernetes service account can become. |
| `who-can` | Every Kubernetes service account that can become a cloud principal. |

`can-become` and `who-can` test **every audience** some trust accepts, not only the
cloud default: anyone who can create a pod with a service account can request a
projected token for any audience. The `AUDIENCES` column shows which ones work.

### What `collect` runs

| Source | Commands |
|--------|----------|
| Kubernetes | `kubectl get --raw /.well-known/openid-configuration`, `kubectl get serviceaccounts -A` |
| AWS | `aws iam list-roles` |
| GCP | `gcloud iam workload-identity-pools list` / `providers list`, `gcloud iam service-accounts list` / `get-iam-policy` |
| Azure | `az identity list`, `az identity federated-credential list`; with `--azure-apps`: `az ad app list`, `az ad app federated-credential list` |

## Inputs

| Flag | Cloud | Export with |
|------|-------|-------------|
| `--aws F` | AWS | `aws iam get-role --role-name R` (or the raw / URL-encoded trust policy) |
| `--gcp F` | GCP | `gcloud iam service-accounts get-iam-policy SA --format=json` |
| `--gcp-provider F` | GCP | `gcloud iam workload-identity-pools providers list --workload-identity-pool=P --location=global --format=json` |
| `--azure F` | Azure | `az identity federated-credential list` / `az ad app federated-credential list` |
| `--k8s F` | Kubernetes | cluster file as written by `collect` (`name`, `issuer`, `serviceAccounts`) |
| `DIR` | all | folder with `k8s/`, `aws/`, `gcp/`, `gcp/providers/`, `azure/` |

The principal name is the file name without the extension.

## Checks

| ID | Severity | AWS | GCP | Azure |
|----|----------|-----|-----|-------|
| FED001 | critical | no `sub` condition | pool-wide grant + provider without `attributeCondition`; multi-tenant issuer (GitHub, GitLab, TFC) without condition | flexible credential expression without `sub` |
| FED002 | high | `StringLike` wildcard `sub` | `principalSet` for the whole pool or a GKE namespace | `matches` wildcard on `sub` |
| FED003 | medium | no `aud` condition | — (GCP checks the audience by default) | — (audience is required) |
| FED007 | medium | accepts another cloud's audience | `allowedAudiences` contains another cloud's audience | `audiences` contains another cloud's audience |

Graph checks (need cluster snapshots in `k8s/`; all clouds):

| ID | Severity | Rule |
|----|----------|------|
| FED004 | high | Several clusters share one issuer: a dev token is accepted wherever prod is trusted |
| FED005 | medium | SA annotation (`eks.amazonaws.com/role-arn`, `iam.gke.io/gcp-service-account`, `azure.workload.identity/client-id`) points to a principal whose trust does not accept the SA with the default audience: broken or stale |
| FED006 | high | Principal reachable from more than `-blast-radius` SAs (default 5) or from more than one namespace |
| FED008 | medium | Trusted issuer matches no collected cluster (and is not a known CI issuer): uncollected source, or a dangling trust to a deleted cluster |

FED008 is only as good as collection coverage: collect every cluster before acting on it.
Azure client IDs in FED005 are resolved through `_meta/manifest.json`, so they need a `collect` snapshot.

Verdicts for `-sub`: `ALLOWED`, `CONDITIONAL` (depends on CEL, IAM conditions or
extra claims federa does not evaluate), `DENIED` (shown with `-all`).

Exit codes: `0` clean, `3` findings, `1` error, `2` usage.

Design and roadmap: [docs/design.md](docs/design.md).
