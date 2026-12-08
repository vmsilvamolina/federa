#!/usr/bin/env bash
# End-to-end test of the generated Kyverno policies in a real cluster.
#
#   scripts/e2e-kind.sh          create cluster, install Kyverno, run checks
#   KEEP=1 scripts/e2e-kind.sh   keep the cluster afterwards
#
# Uses its own kubeconfig (never touches ~/.kube/config) and a kind cluster
# named federa-e2e. Needs docker, kind, kubectl, helm.
set -euo pipefail
cd "$(dirname "$0")/.."

CLUSTER=federa-e2e
export KUBECONFIG="${KUBECONFIG_E2E:-$PWD/dist/e2e/kubeconfig}"
OUT=dist/e2e
mkdir -p "$OUT"
# Isolated Helm config/cache: don't read or write the user's repositories.
export HELM_REPOSITORY_CONFIG="$PWD/$OUT/helm/repositories.yaml"
export HELM_REPOSITORY_CACHE="$PWD/$OUT/helm/cache"
export HELM_CONFIG_HOME="$PWD/$OUT/helm/config"
export HELM_CACHE_HOME="$PWD/$OUT/helm/cachehome"
mkdir -p "$HELM_REPOSITORY_CACHE" "$HELM_CONFIG_HOME" "$HELM_CACHE_HOME"

cleanup() {
  if [[ "${KEEP:-0}" != "1" ]]; then
    kind delete cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

if ! kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
  kind create cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" --wait 180s
fi

echo "== Kyverno"
helm upgrade --install kyverno kyverno --repo https://kyverno.github.io/kyverno/ \
  -n kyverno --create-namespace --wait --timeout 10m >/dev/null
kubectl -n kyverno get deploy -o custom-columns=NAME:.metadata.name,IMAGE:.spec.template.spec.containers[0].image --no-headers

echo "== SPIRE CRD (ClusterSPIFFEID)"
kubectl apply -f https://raw.githubusercontent.com/spiffe/spire-controller-manager/main/config/crd/bases/spire.spiffe.io_clusterspiffeids.yaml
kubectl wait --for=condition=Established crd/clusterspiffeids.spire.spiffe.io --timeout=60s >/dev/null

echo "== Policies (Enforce)"
go build -o bin/federa ./cmd/federa
bin/federa policy testdata -cluster eks-prod -mode Enforce > "$OUT/policies.yaml"
kubectl apply -f "$OUT/policies.yaml"
# ValidatingPolicies become ready once Kyverno has compiled and registered them.
for p in $(kubectl get validatingpolicies.policies.kyverno.io -o name); do
  kubectl wait --for=jsonpath='{.status.conditionStatus.ready}'=true "$p" --timeout=120s >/dev/null 2>&1 || {
    echo "policy $p not ready:"; kubectl get "$p" -o jsonpath='{.status}'; echo; exit 1; }
done
kubectl get validatingpolicies.policies.kyverno.io

echo "== Admission"
# name|namespace|annotation-key|annotation-value|expected (allow|deny)
cases=(
  "api|payments|eks.amazonaws.com/role-arn|arn:aws:iam::111122223333:role/payments-s3|allow"
  "worker|payments|eks.amazonaws.com/role-arn|arn:aws:iam::111122223333:role/payments-s3|deny"
  "newapp|shop|eks.amazonaws.com/role-arn|arn:aws:iam::111122223333:role/wildcard-role|deny"
  "reports|analytics|iam.gke.io/gcp-service-account|analytics-admin@acme.iam.gserviceaccount.com|deny"
  "legacy|payments|azure.workload.identity/client-id|22222222-2222-2222-2222-222222222222|deny"
  "kv|payments|azure.workload.identity/client-id|11111111-1111-1111-1111-111111111111|deny"
  "plain|default|||allow"
)
fail=0
for c in "${cases[@]}"; do
  IFS='|' read -r name ns key val want <<<"$c"
  kubectl create namespace "$ns" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  ann=""
  [[ -n "$key" ]] && ann="  annotations:
    $key: \"$val\""
  manifest="apiVersion: v1
kind: ServiceAccount
metadata:
  name: $name
  namespace: $ns
$ann"
  if msg=$(printf '%s\n' "$manifest" | kubectl apply -f - 2>&1); then got=allow; else got=deny; fi
  if [[ "$got" == "$want" ]]; then status=ok; else status=FAIL; fail=1; fi
  printf '%-4s %-22s want=%-5s got=%-5s\n' "$status" "$ns/$name" "$want" "$got"
  [[ "$got" == deny ]] && printf '     %s\n' "$(echo "$msg" | tr '\n' ' ' | cut -c1-220)"
done

spiffe() { # name template podSelector-yaml want
  local manifest="apiVersion: spire.spiffe.io/v1alpha1
kind: ClusterSPIFFEID
metadata:
  name: $1
spec:
  spiffeIDTemplate: \"$2\"
$3"
  if msg=$(printf '%s\n' "$manifest" | kubectl apply -f - 2>&1); then got=allow; else got=deny; fi
  if [[ "$got" == "$4" ]]; then status=ok; else status=FAIL; fail=1; fi
  printf '%-4s %-22s want=%-5s got=%-5s\n' "$status" "ClusterSPIFFEID/$1" "$4" "$got"
  [[ "$got" == deny ]] && printf '     %s\n' "$(echo "$msg" | tr '\n' ' ' | cut -c1-220)"
  return 0
}
spiffe per-namespace 'spiffe://{{ .TrustDomain }}/ns/{{ .PodMeta.Namespace }}' "" deny
spiffe per-sa 'spiffe://{{ .TrustDomain }}/ns/{{ .PodMeta.Namespace }}/sa/{{ .PodSpec.ServiceAccountName }}' "" allow
spiffe web-only 'spiffe://{{ .TrustDomain }}/web' "  podSelector:
    matchLabels:
      app: web" allow

if [[ $fail -ne 0 ]]; then
  echo "E2E FAILED"
  exit 1
fi
echo "E2E OK"
