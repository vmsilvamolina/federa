# federa — design

## Problem

A Kubernetes workload can obtain cloud credentials through OIDC federation:

| Cloud | Mechanism | Link from K8s |
|-------|-----------|---------------|
| AWS   | IRSA (`AssumeRoleWithWebIdentity`), EKS Pod Identity | SA annotation `eks.amazonaws.com/role-arn`, Pod Identity association |
| GCP   | Workload Identity / Workload Identity Federation | SA annotation `iam.gke.io/gcp-service-account`, WIF pool provider |
| Azure | Workload Identity (federated identity credential) | SA annotation `azure.workload.identity/client-id` |

With SPIFFE/SPIRE the identity is a SPIFFE ID (`spiffe://td/ns/x/sa/y`) and the
JWT-SVID is presented to the same cloud federation endpoints.

Each cloud only shows its own half of the trust. Nobody answers:

> **What can this workload become, across every cloud?**

and the reverse:

> **Which workloads can become this cloud principal?**

## Core model

Directed graph.

Nodes:
- `Workload` — pod / deployment (optional, v0.2)
- `ServiceAccount` — `system:serviceaccount:<ns>:<name>`
- `SPIFFEID` — `spiffe://...`
- `Issuer` — OIDC issuer URL (cluster, SPIRE OIDC discovery provider, GitHub Actions...)
- `CloudPrincipal` — AWS IAM role, GCP service account, Azure managed identity / app
- `Permission` — summarized effective permissions (later)

Edges:
- `ServiceAccount -> SPIFFEID` : `attests-as` (SPIRE registration entry selectors)
- `ServiceAccount -> Issuer` : `issued-by`
- `Issuer -> CloudPrincipal` : `can-assume` (evidence: trust policy / federated credential + matched conditions)
- `CloudPrincipal -> CloudPrincipal` : `can-chain` (role chaining, SA impersonation)
- `CloudPrincipal -> Permission` : `grants`

Collection shells out to the cloud CLIs instead of linking the SDKs: no
dependencies, reuses the operator's existing auth, and the snapshot on disk is
reviewable audit evidence that `scan` can re-analyze offline.

A workload can mint a projected token for **any** audience, so edges are computed
for every audience accepted anywhere in the snapshot (plus each cloud default).

Key point: the `can-assume` edge is computed from the **trust conditions**, not from
annotations. Annotations say what the workload *intends* to use; trust policies say
what *any* token holder from that issuer *can* use.

## Findings (analyzers)

| ID | Severity | Rule |
|----|----------|------|
| FED001 | critical | Federated trust with no `sub` condition: any identity from the issuer can assume |
| FED002 | high     | `sub` condition with wildcard (`system:serviceaccount:*:*`, `spiffe://td/*`) |
| FED003 | medium   | No `aud` condition |
| FED004 | high     | Issuer shared across clusters/environments (dev token can assume prod role) |
| FED005 | medium   | Annotation points to principal whose trust does not allow the SA (broken / stale) |
| FED006 | high     | Principal reachable from more than N service accounts (blast radius) |
| FED007 | medium   | Trust accepts an audience owned by another cloud: a token minted for cloud A is replayable against cloud B |
| FED008 | medium   | Trusted issuer matches no collected cluster or SPIRE server (dangling trust or uncollected source) |
| FED009 | high     | SPIRE entry gives a SPIFFE ID to a whole namespace and that ID reaches cloud principals |

FED001–003 and FED007 are per-principal analyzers implemented for AWS, GCP and Azure.
FED004–006, FED008 and FED009 run on the graph and need cluster or SPIRE snapshots.

## Roadmap

- **v0.1** (done) — Offline analysis of AWS trust policies, GCP SA IAM policies + WIF providers, Azure federated credentials. FED001–003, FED007. `federa scan` with `-sub` cross-cloud query.
- **v0.2** (done) — `collect` via the cloud CLIs (Kubernetes SAs + issuer, AWS IAM roles, GCP SA policies + WIF providers, Azure managed identities + app registrations). Graph built from snapshot testing every accepted audience. `can-become` / `who-can`. GKE pools scoped to GKE issuers of the same project.
  - Not yet: EKS Pod Identity associations (not OIDC: `eks:ListPodIdentityAssociations`), multiple AWS accounts with same role names (name collisions in snapshot).
- **v0.3** (done) — Graph checks FED004 (shared issuer), FED005 (broken/stale annotation), FED006 (blast radius, `-blast-radius`), FED008 (orphan issuer).
- **v0.4** (done) — SPIRE: registration entries via `kubectl exec ... entry show`, `ServiceAccount -attests-as-> SPIFFE ID -can-assume-> principal`, two-hop `can-become` / `who-can`, FED009.
  - Not yet: SPIRE federation (`federates_with`, foreign trust domains), ClusterSPIFFEID templates before entries exist, non-Kubernetes attestors (unix, docker, VMs) as identity sources.
- **v0.5** (done) — Output: SARIF 2.1.0 (rule metadata, `security-severity`, fingerprints, snapshot file locations), `wgpolicyk8s.io/v1alpha2` ClusterPolicyReport, `graph` command with Mermaid / DOT / JSON and focused subgraphs. `scan -exit-zero` for CI.
  - Not yet: `openreports.io` Reports API (successor of wgpolicyk8s.io), per-namespace PolicyReports for FED005/FED009.
- **v0.6** (done) — `federa policy`: Kyverno `ValidatingPolicy` (CEL) generation. Block annotations to over-trusted principals, per-cluster allowlist of trusted annotations (FED005 at admission), ClusterSPIFFEID per service account (FED009 at the source). Verified with the kyverno CLI 1.20 in tests.
  - Not yet: `kyverno test` suite published with the policies; Gatekeeper/OPA and ValidatingAdmissionPolicy outputs; an allowlist that tracks new ServiceAccounts without regeneration (needs a controller or `resource.Get` against a federa-managed ConfigMap).
