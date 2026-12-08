#!/usr/bin/env bash
# End-to-end test of `collect`, `scan -o policyreport` and Kyverno background
# scans in a real cluster, with Policy Reporter reading the reports.
#
#   scripts/e2e-collect.sh          create cluster, run checks, delete it
#   KEEP=1 scripts/e2e-collect.sh   keep the cluster afterwards
#
# The kind API server is started with the issuer of testdata's eks-prod
# cluster, so the collected cluster lines up with the cloud fixtures in
# testdata/. Own kubeconfig and Helm cache under dist/e2e-collect.
set -euo pipefail
cd "$(dirname "$0")/.."

CLUSTER=federa-collect
CTX=kind-$CLUSTER
ISSUER=https://oidc.eks.us-east-1.amazonaws.com/id/ABC
OUT=$PWD/dist/e2e-collect
mkdir -p "$OUT"
export KUBECONFIG="$OUT/kubeconfig"
export HELM_REPOSITORY_CONFIG="$OUT/helm/repositories.yaml" HELM_REPOSITORY_CACHE="$OUT/helm/cache" \
  HELM_CONFIG_HOME="$OUT/helm/config" HELM_CACHE_HOME="$OUT/helm/cachehome"
mkdir -p "$HELM_REPOSITORY_CACHE"

PF=""
cleanup() {
  if [[ -n "$PF" ]]; then kill "$PF" 2>/dev/null || true; wait "$PF" 2>/dev/null || true; fi
  if [[ "${KEEP:-0}" != "1" ]]; then
    kind delete cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

fail=0
check() { # description, condition result (0 = ok)
  if [[ "$2" == 0 ]]; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi
}
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

if ! kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
  kind create cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" --wait 180s --config - <<EOF
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
- role: control-plane
  kubeadmConfigPatches:
  - |
    kind: ClusterConfiguration
    apiServer:
      extraArgs:
      - name: service-account-issuer
        value: $ISSUER
EOF
fi

echo "== Workloads and a least-privilege collector identity"
for ns in payments shop analytics; do
  kubectl create namespace "$ns" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
done
kubectl apply -f - >/dev/null <<'EOF'
apiVersion: v1
kind: ServiceAccount
metadata: {name: api, namespace: payments, annotations: {eks.amazonaws.com/role-arn: "arn:aws:iam::111122223333:role/payments-s3", unrelated: "dropped"}}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: worker, namespace: payments, annotations: {eks.amazonaws.com/role-arn: "arn:aws:iam::111122223333:role/payments-s3"}}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: stale, namespace: shop, annotations: {eks.amazonaws.com/role-arn: "arn:aws:iam::111122223333:role/deleted-role"}}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: reports, namespace: analytics, annotations: {iam.gke.io/gcp-service-account: "analytics-admin@acme.iam.gserviceaccount.com"}}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: federa-reader, namespace: default}
---
# All `collect` needs: list service accounts. The discovery document is
# readable by every service account through the default
# system:service-account-issuer-discovery binding.
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: federa-reader}
rules:
- apiGroups: [""]
  resources: [serviceaccounts]
  verbs: [list]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: federa-reader}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: federa-reader}
subjects: [{kind: ServiceAccount, name: federa-reader, namespace: default}]
EOF
READER="$OUT/reader.kubeconfig"
kubectl config view --raw --minify > "$READER"
KUBECONFIG="$READER" kubectl config set-credentials reader \
  --token="$(kubectl -n default create token federa-reader --duration 1h)" >/dev/null
KUBECONFIG="$READER" kubectl config set-context "$CTX" --user=reader >/dev/null

echo "== collect (as federa-reader)"
go build -o bin/federa ./cmd/federa
rm -rf "$OUT/snap"
KUBECONFIG="$READER" bin/federa collect -out "$OUT/snap" --context "$CTX"
K8S="$OUT/snap/k8s/$CTX.json"
[[ "$(json 'd["issuer"]' <"$K8S")" == "$ISSUER" ]]; check "issuer read from discovery" $?
[[ "$(json '[s.get("annotations") for s in d["serviceAccounts"] if s["name"]=="api"][0]' <"$K8S")" == "{'eks.amazonaws.com/role-arn': 'arn:aws:iam::111122223333:role/payments-s3'}" ]]
check "only federation annotations kept" $?

echo "== scan against the cloud fixtures"
SNAP="$OUT/combined"
rm -rf "$SNAP" && mkdir -p "$SNAP/k8s"
cp -r testdata/aws testdata/gcp testdata/azure testdata/_meta "$SNAP/"
cp "$K8S" "$SNAP/k8s/"
got=$(bin/federa scan "$SNAP" -o json -exit-zero | json '",".join(sorted(f["resource"]["namespace"]+"/"+f["resource"]["name"] for f in d["findings"] if f["id"]=="FED005"))')
[[ "$got" == "analytics/reports,payments/worker,shop/stale" ]]; check "FED005 on reports, worker, stale (got $got)" $?

echo "== Kyverno + Policy Reporter"
helm upgrade --install kyverno kyverno --repo https://kyverno.github.io/kyverno/ \
  -n kyverno --create-namespace --wait --timeout 10m >/dev/null
helm upgrade --install policy-reporter policy-reporter --repo https://kyverno.github.io/policy-reporter \
  -n policy-reporter --create-namespace --set rest.enabled=true --set metrics.enabled=true --wait --timeout 5m >/dev/null

echo "== scan -o policyreport into Policy Reporter"
bin/federa scan "$SNAP" -o policyreport -exit-zero > "$OUT/report.json"
want=$(json 'len(d["results"])' <"$OUT/report.json")
kubectl apply --server-side -f "$OUT/report.json" >/dev/null
check "ClusterPolicyReport accepted by the wgpolicyk8s.io CRD" 0
kubectl -n policy-reporter port-forward svc/policy-reporter 18080:8080 >/dev/null 2>&1 & PF=$!
api=""
for _ in $(seq 1 30); do
  c=$(curl -sf "localhost:18080/v1/cluster-resources/results?sources=federa" | json 'd["count"]' 2>/dev/null || echo 0)
  n=$(curl -sf "localhost:18080/v1/namespaced-resources/results?sources=federa" | json 'd["count"]' 2>/dev/null || echo 0)
  api="$c+$n"
  (( c + n == want )) && break
  sleep 2
done
(( c + n == want )); check "Policy Reporter shows all $want results (cluster+namespaced: $api)" $?

echo "== Policies in Audit: background scan"
bin/federa policy "$SNAP" -cluster "$CTX" -mode Audit > "$OUT/policies.yaml"
kubectl apply -f "$OUT/policies.yaml" >/dev/null
kubectl wait --for=jsonpath='{.status.conditionStatus.ready}'=true validatingpolicies.policies.kyverno.io --all --timeout=120s >/dev/null
fails=""
for _ in $(seq 1 36); do
  fails=$(kubectl get policyreports -A -o json | json '",".join(sorted({r["scope"]["namespace"]+"/"+r["scope"]["name"] for r in d["items"] for x in r.get("results",[]) if x["policy"].startswith("federa-trusted-annotations") and x["result"]=="fail"}))')
  [[ "$fails" == "analytics/reports,payments/worker,shop/stale" ]] && break
  sleep 5
done
[[ "$fails" == "analytics/reports,payments/worker,shop/stale" ]]; check "background scan fails the same 3 service accounts (got $fails)" $?

if [[ $fail -ne 0 ]]; then
  echo "E2E FAILED"
  exit 1
fi
echo "E2E OK"
