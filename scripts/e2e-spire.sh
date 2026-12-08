#!/usr/bin/env bash
# End-to-end test of the SPIRE layer against a real SPIRE install: the
# hardened Helm chart (spire-server, agent, spire-controller-manager, OIDC
# Discovery Provider) in kind.
#
#   scripts/e2e-spire.sh          create cluster, run checks, delete it
#   KEEP=1 scripts/e2e-spire.sh   keep the cluster afterwards
#
# Trust domain and JWT issuer match testdata's SPIRE fixtures, so the
# collected server lines up with the cloud principals in testdata/.
set -euo pipefail
cd "$(dirname "$0")/.."

CLUSTER=federa-spire
CTX=kind-$CLUSTER
TD=acme.example
ISSUER=https://oidc-discovery.acme.example
CHARTS=https://spiffe.github.io/helm-charts-hardened/
OUT=$PWD/dist/e2e-spire
mkdir -p "$OUT"
export KUBECONFIG="$OUT/kubeconfig"
export HELM_REPOSITORY_CONFIG="$OUT/helm/repositories.yaml" HELM_REPOSITORY_CACHE="$OUT/helm/cache" \
  HELM_CONFIG_HOME="$OUT/helm/config" HELM_CACHE_HOME="$OUT/helm/cachehome"
mkdir -p "$HELM_REPOSITORY_CACHE"

cleanup() {
  if [[ "${KEEP:-0}" != "1" ]]; then
    kind delete cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

fail=0
check() { if [[ "$2" == 0 ]]; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

if ! kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
  kind create cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" --wait 180s
fi

echo "== SPIRE (hardened chart quickstart layout: namespace spire-mgmt)"
helm upgrade --install spire-crds spire-crds --repo "$CHARTS" -n spire-mgmt --create-namespace --wait >/dev/null
helm upgrade --install spire spire --repo "$CHARTS" -n spire-mgmt --wait --timeout 10m \
  --set global.spire.trustDomain=$TD --set global.spire.jwtIssuer=$ISSUER \
  --set global.spire.clusterName=$CLUSTER --set global.spire.namespaces.create=true >/dev/null
helm -n spire-mgmt list -o json | json '" ".join(r["chart"]+"/"+r["app_version"] for r in d)'
CLASS=$(kubectl get clusterspiffeid -o json | json 'd["items"][0]["spec"]["className"]')

echo "== Workloads"
kubectl apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Namespace
metadata: {name: payments}
---
apiVersion: v1
kind: Namespace
metadata: {name: batch}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: api, namespace: payments}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: job, namespace: batch}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: job2, namespace: batch}
---
apiVersion: v1
kind: Pod
metadata: {name: api, namespace: payments}
spec: {serviceAccountName: api, containers: [{name: c, image: registry.k8s.io/pause:3.10}]}
---
apiVersion: v1
kind: Pod
metadata: {name: job, namespace: batch}
spec: {serviceAccountName: job, containers: [{name: c, image: registry.k8s.io/pause:3.10}]}
---
apiVersion: v1
kind: Pod
metadata: {name: job2, namespace: batch}
spec: {serviceAccountName: job2, containers: [{name: c, image: registry.k8s.io/pause:3.10}]}
---
# Namespace-wide identity: both SAs in batch get the same SPIFFE ID (FED009).
apiVersion: spire.spiffe.io/v1alpha1
kind: ClusterSPIFFEID
metadata: {name: batch-per-namespace}
spec:
  className: $CLASS
  spiffeIDTemplate: "spiffe://{{ .TrustDomain }}/ns/{{ .PodMeta.Namespace }}"
  namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: batch}}
EOF
kubectl wait --for=condition=Ready pod --all -n payments --timeout=120s >/dev/null
kubectl wait --for=condition=Ready pod --all -n batch --timeout=120s >/dev/null

echo "== JWT-SVID and OIDC discovery"
svc=$(kubectl -n spire-mgmt exec spire-server-0 -c spire-server -- \
  /opt/spire/bin/spire-server jwt mint -spiffeID spiffe://$TD/ns/batch -audience sts.amazonaws.com | tail -1)
claims=$(echo "$svc" | cut -d. -f2 | python3 -c "import sys,base64,json; p=sys.stdin.read().strip(); p+='='*(-len(p)%4); d=json.loads(base64.urlsafe_b64decode(p)); print(d['iss'], d['sub'])")
[[ "$claims" == "$ISSUER spiffe://$TD/ns/batch" ]]; check "JWT-SVID iss=jwtIssuer, sub=SPIFFE ID" $?
kubectl -n spire-mgmt port-forward svc/spire-spiffe-oidc-discovery-provider 18443:443 >/dev/null 2>&1 & PF=$!
disc=""
for _ in $(seq 1 15); do
  disc=$(curl -sk -H "Host: ${ISSUER#https://}" https://localhost:18443/.well-known/openid-configuration | json 'd["issuer"]' 2>/dev/null) && break
  sleep 1
done
kill $PF 2>/dev/null || true; wait $PF 2>/dev/null || true
[[ "$disc" == "$ISSUER" ]]; check "discovery provider advertises the issuer" $?

echo "== collect (spire-server namespace auto-detected)"
go build -o bin/federa ./cmd/federa
# spire-controller-manager reconciles entries asynchronously: wait for all 3.
for _ in $(seq 1 30); do
  rm -rf "$OUT/snap"
  bin/federa collect -out "$OUT/snap" --context "$CTX" --spire-context "$CTX" --spire-issuer "$ISSUER" >"$OUT/collect.log" 2>&1 || true
  n=$(json 'sum(1 for e in d["entries"] if e["spiffe_id"]["path"] in ("/ns/payments/sa/api","/ns/batch"))' <"$OUT/snap/spire/$CTX.json" 2>/dev/null || echo 0)
  [[ "$n" == 3 ]] && break
  sleep 2
done
cat "$OUT/collect.log"
grep -q "spire-mgmt/spire-server-0" "$OUT/collect.log"; check "found spire-server in spire-mgmt" $?
pods=$(json '",".join(sorted(p["namespace"]+"/"+p["serviceAccount"] for p in d.get("pods",{}).values() if p["namespace"] in ("payments","batch")))' <"$OUT/snap/spire/$CTX.json")
[[ "$pods" == "batch/job,batch/job2,payments/api" ]]; check "pod-uid entries resolved to service accounts ($pods)" $?

echo "== scan against the cloud fixtures"
SNAP="$OUT/combined"
rm -rf "$SNAP" && mkdir -p "$SNAP"
cp -r testdata/aws testdata/gcp testdata/azure testdata/_meta "$SNAP/"
cp -r "$OUT/snap/k8s" "$OUT/snap/spire" "$SNAP/"
# An AWS role trusting the namespace-wide SPIFFE ID.
sed "s|spiffe://$TD/ns/payments/sa/api|spiffe://$TD/ns/batch|" testdata/aws/spiffe-ledger.json >"$SNAP/aws/batch-reports.json"

# can-become exits 3 when it finds paths.
become() { { bin/federa can-become "$SNAP" -sa "$1" || true; } | awk 'NR>2 {print $1" "$2" "$3}' | tr '\n' ';'; }
got=$(become payments/api)
[[ "$got" == "ALLOWED aws:spiffe-ledger spiffe://$TD/ns/payments/sa/api;" ]]; check "payments/api -> SPIFFE ID -> aws:spiffe-ledger ($got)" $?
got=$(become batch/job2)
[[ "$got" == "ALLOWED aws:batch-reports spiffe://$TD/ns/batch;" ]]; check "batch/job2 -> namespace ID -> aws:batch-reports ($got)" $?
got=$({ bin/federa can-become "$SNAP" -sa payments/default || true; } | tail -1)
[[ "$got" == *nothing* ]]; check "an SA with no pod gets no SPIFFE ID" $?
got=$(bin/federa scan "$SNAP" -o json -exit-zero | json '",".join(f["principal"] for f in d["findings"] if f["id"]=="FED009")')
[[ "$got" == "spiffe://$TD/ns/batch" ]]; check "FED009 on the namespace-wide ID ($got)" $?

if [[ $fail -ne 0 ]]; then
  echo "E2E FAILED"
  exit 1
fi
echo "E2E OK"
