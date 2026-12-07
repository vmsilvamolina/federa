# federa

**What can this workload become, across clouds?**

`federa` maps workload identity federation (Kubernetes ServiceAccounts, SPIFFE IDs,
CI OIDC tokens) to the cloud principals they can assume in **AWS, GCP and Azure**,
and flags over-trusted federation.

Status: v0.1. Offline analysis of exported trust configuration.

## Quick start

```sh
go build -o bin/federa ./cmd/federa

# Findings across all clouds
bin/federa scan testdata

# What can this service account become?
bin/federa scan testdata \
  -sub system:serviceaccount:payments:api \
  -issuer https://oidc.eks.us-east-1.amazonaws.com/id/ABC \
  -aud sts.amazonaws.com
```

The second query shows the cross-cloud problem: a token minted **for AWS**
(`aud=sts.amazonaws.com`) is also accepted by a GCP WIF provider and an Entra
federated credential, so it opens principals in all three clouds.

## Inputs

| Flag | Cloud | Export with |
|------|-------|-------------|
| `--aws F` | AWS | `aws iam get-role --role-name R` (or the raw / URL-encoded trust policy) |
| `--gcp F` | GCP | `gcloud iam service-accounts get-iam-policy SA --format=json` |
| `--gcp-provider F` | GCP | `gcloud iam workload-identity-pools providers list --workload-identity-pool=P --location=global --format=json` |
| `--azure F` | Azure | `az identity federated-credential list` / `az ad app federated-credential list` |
| `DIR` | all | folder with `aws/`, `gcp/`, `gcp/providers/`, `azure/` |

The principal name is the file name without the extension.

## Checks

| ID | Severity | AWS | GCP | Azure |
|----|----------|-----|-----|-------|
| FED001 | critical | no `sub` condition | pool-wide grant + provider without `attributeCondition`; multi-tenant issuer (GitHub, GitLab, TFC) without condition | flexible credential expression without `sub` |
| FED002 | high | `StringLike` wildcard `sub` | `principalSet` for the whole pool or a GKE namespace | `matches` wildcard on `sub` |
| FED003 | medium | no `aud` condition | — (GCP checks the audience by default) | — (audience is required) |
| FED007 | medium | accepts another cloud's audience | `allowedAudiences` contains another cloud's audience | `audiences` contains another cloud's audience |

Verdicts for `-sub`: `ALLOWED`, `CONDITIONAL` (depends on CEL, IAM conditions or
extra claims federa does not evaluate), `DENIED` (shown with `-all`).

Exit codes: `0` clean, `3` findings, `1` error, `2` usage.

Design and roadmap: [docs/design.md](docs/design.md).
