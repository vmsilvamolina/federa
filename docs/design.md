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
- `Permission` — summarized effective permissions (v0.3)

Edges:
- `ServiceAccount -> Issuer` : `issued-by`
- `Issuer -> CloudPrincipal` : `can-assume` (evidence: trust policy / federated credential + matched conditions)
- `CloudPrincipal -> CloudPrincipal` : `can-chain` (role chaining, SA impersonation)
- `CloudPrincipal -> Permission` : `grants`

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

FED001–003 and FED007 are implemented for AWS, GCP and Azure (see README for the per-cloud mapping).

## Roadmap

- **v0.1** (done) — Offline analysis of AWS trust policies, GCP SA IAM policies + WIF providers, Azure federated credentials. FED001–003, FED007. `federa scan` with `-sub` cross-cloud query.
- **v0.2** — Live collectors: Kubernetes (SAs, annotations, cluster issuer), AWS (IAM roles, OIDC providers, Pod Identity), GCP (SA policies, WIF pools), Azure (managed identities, app registrations). Build the graph; `who-can <principal>` reverse query.
- **v0.3** — FED004 (shared issuer), FED005 (stale annotation), FED006 (blast radius) from the graph.
- **v0.4** — SPIRE: read registration entries, map SPIFFE IDs -> SAs -> cloud.
- **v0.5** — Output: Mermaid/Graphviz, SARIF, Kyverno PolicyReport CRD.
- Later — Kyverno policy generator to block annotations pointing at over-trusted principals.
