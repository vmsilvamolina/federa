#!/usr/bin/env bash
# Real-cloud lab: checks federa's predictions against AWS STS and Entra ID by
# exchanging every token federa reasons about.
#
#   scripts/cloud-lab.sh up      public issuer (S3), kind cluster, AWS roles, Azure identities,
#                                GCP project with Workload Identity pools
#   scripts/cloud-lab.sh spire   point SPIRE_CONTEXT's jwtIssuer at the lab issuer, add SPIFFE principals
#   scripts/cloud-lab.sh test    collect, scan, and compare can-become with real token exchanges
#   scripts/cloud-lab.sh down    delete everything and roll SPIRE back
#
# Env: AWS_PROFILE_LAB (personal), AWS_REGION_LAB (us-east-1), AZ_SUB (LAB),
#      AZ_LOCATION (eastus), GCP_LAB (1; 0 skips GCP), SPIRE_CONTEXT, SPIRE_NAMESPACE (spire-mgmt),
#      SPIRE_RELEASE (spire), SPIFFE_ID (SPIFFE ID the SPIFFE principals trust).
#
# Every cloud resource is named federa-lab-* and tagged federa-lab=true. The
# permissions given to the lab principals, so that `federa impact` has
# something to rank, reach only the lab: AWS policies scoped to the issuer
# bucket or conditioned on a service that doesn't exist, Azure roles on the
# lab resource group, GCP roles in a project of its own with no other
# resources. The bucket serves only the issuers' discovery documents and public keys.
set -euo pipefail
cd "$(dirname "$0")/.."

OUT=$PWD/dist/cloud-lab
STATE=$OUT/state.env
mkdir -p "$OUT"
AWSP=${AWS_PROFILE_LAB:-personal}
REGION=${AWS_REGION_LAB:-us-east-1}
AZ_SUB=${AZ_SUB:-LAB}
LOC=${AZ_LOCATION:-eastus}
RG=federa-lab
CLUSTER=federa-cloud
KCTX=kind-$CLUSTER
KCFG=$OUT/kubeconfig
SPIRE_NS=${SPIRE_NAMESPACE:-spire-mgmt}
SPIRE_RELEASE=${SPIRE_RELEASE:-spire}
GCP_LAB=${GCP_LAB:-1}
AZ_AUD=api://AzureADTokenExchange
AWS_AUD=sts.amazonaws.com

# shellcheck disable=SC1090
[[ -f $STATE ]] && source "$STATE"
save() { printf -v "$1" '%s' "$2"; printf '%s=%q\n' "$1" "$2" >>"$STATE"; }
die() { echo "error: $*" >&2; exit 1; }
awsc() { aws --profile "$AWSP" --region "$REGION" "$@"; }
azc() { az "$@" --subscription "$AZ_SUB"; }
kk() { kubectl --kubeconfig "$KCFG" --context "$KCTX" "$@"; }
sk() { kubectl --context "$SPIRE_CONTEXT" -n "$SPIRE_NS" "$@"; }
# Own Helm repository config and cache, so broken local repos don't matter.
helmk() {
  HELM_REPOSITORY_CONFIG="$OUT/helm/repositories.yaml" HELM_REPOSITORY_CACHE="$OUT/helm/cache" \
    HELM_CACHE_HOME="$OUT/helm/cachehome" helm --kube-context "$SPIRE_CONTEXT" -n "$SPIRE_NS" "$@"
}

# spire-controller-manager's webhook runs in the spire-server pod. When a
# release change restarts that pod, Helm's patches to ClusterSPIFFEIDs fail
# until it is back, so retry once the pod is ready.
helm_retry() {
  local i
  for i in 1 2 3; do
    helmk "$@" >/dev/null && return 0
    echo "  retrying after spire-server is ready ($i/3)"
    sk rollout status statefulset/spire-server --timeout 180s >/dev/null || true
  done
  return 1
}

issuers() {
  [[ -n ${BUCKET:-} ]] || die "no lab state; run up first"
  BASE=https://$BUCKET.s3.$REGION.amazonaws.com
  KIND_ISS=$BASE/kind
  SPIRE_ISS=$BASE/spire
  KIND_HOST=${KIND_ISS#https://}
  SPIRE_HOST=${SPIRE_ISS#https://}
}

accounts() {
  ACCOUNT=$(awsc sts get-caller-identity --query Account --output text)
  TENANT=$(az account show --subscription "$AZ_SUB" --query tenantId -o tsv)
}

# publish PREFIX ISSUER JWKS: discovery document and keys under s3://BUCKET/PREFIX/.
publish() {
  local d
  d=$(mktemp -d "$OUT/pub.XXXXXX")
  printf '{"issuer":"%s","jwks_uri":"%s/keys","response_types_supported":["id_token"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256","ES256","ES384"]}\n' "$2" "$2" >"$d/oidc"
  printf '%s\n' "$3" >"$d/keys"
  awsc s3 cp "$d/oidc" "s3://$BUCKET/$1/.well-known/openid-configuration" --content-type application/json --cache-control max-age=60 >/dev/null
  awsc s3 cp "$d/keys" "s3://$BUCKET/$1/keys" --content-type application/json --cache-control max-age=60 >/dev/null
  curl -fsS "$2/.well-known/openid-configuration" >/dev/null || die "$2 discovery not publicly readable"
  echo "  published $2 ($(python3 -c 'import json,sys; print(len(json.load(sys.stdin)["keys"]))' <"$d/keys") keys)"
}

# provider ISSUER CLIENT_ID...: IAM OIDC provider ARN, created if missing.
provider() {
  local arn=arn:aws:iam::$ACCOUNT:oidc-provider/${1#https://}
  if ! awsc iam get-open-id-connect-provider --open-id-connect-provider-arn "$arn" >/dev/null 2>&1; then
    awsc iam create-open-id-connect-provider --url "$1" --client-id-list "${@:2}" \
      --tags Key=federa-lab,Value=true >/dev/null
  fi
  echo "$arn"
}

# role NAME TRUST_JSON: create or update a role.
role() {
  if awsc iam get-role --role-name "$1" >/dev/null 2>&1; then
    awsc iam update-assume-role-policy --role-name "$1" --policy-document "$2"
  else
    awsc iam create-role --role-name "$1" --assume-role-policy-document "$2" \
      --description "federa cloud lab" --tags Key=federa-lab,Value=true >/dev/null
  fi
  echo "  aws role $1"
}

trustdoc() { # PROVIDER_ARN OPERATOR CONDITIONS_JSON
  printf '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"%s"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"%s":%s}}]}' "$1" "$2" "$3"
}

uami() { # NAME -> client ID
  azc identity create -g "$RG" -n "$1" -l "$LOC" --tags federa-lab=true --query clientId -o tsv
}

fic() { # IDENTITY NAME ISSUER SUBJECT
  azc identity federated-credential create -g "$RG" --identity-name "$1" -n "$2" \
    --issuer "$3" --subject "$4" --audiences "$AZ_AUD" >/dev/null
  echo "  azure $1 <- $4"
}

rbac() { # PRINCIPAL_OBJECT_ID ROLE: assign ROLE on the lab resource group
  azc role assignment create --assignee-object-id "$1" --assignee-principal-type ServicePrincipal \
    --role "$2" --scope "$(azc group show -n "$RG" --query id -o tsv)" >/dev/null
}

gcpc() { gcloud --project "$GCP_PROJECT" --quiet "$@"; }
gcp_pool_path() { echo "projects/$GCP_NUM/locations/global/workloadIdentityPools/$1"; }
gcp_sa() { echo "$1@$GCP_PROJECT.iam.gserviceaccount.com"; }

gcp_pool() { # POOL PROVIDER ISSUER [ALLOWED_AUDIENCES]
  gcpc iam workload-identity-pools describe "$1" --location=global >/dev/null 2>&1 ||
    gcpc iam workload-identity-pools create "$1" --location=global --display-name="federa lab $1" >/dev/null
  local aud=()
  [[ -n ${4:-} ]] && aud=(--allowed-audiences="$4")
  if ! gcpc iam workload-identity-pools providers describe "$2" --workload-identity-pool="$1" --location=global >/dev/null 2>&1; then
    gcpc iam workload-identity-pools providers create-oidc "$2" --workload-identity-pool="$1" --location=global \
      --issuer-uri="$3" --attribute-mapping=google.subject=assertion.sub ${aud[@]+"${aud[@]}"} >/dev/null
  fi
  echo "  gcp pool $1/$2${4:+ (allowedAudiences $4)}"
}

gcp_bind() { # SA_NAME MEMBER
  gcpc iam service-accounts describe "$(gcp_sa "$1")" >/dev/null 2>&1 ||
    gcpc iam service-accounts create "$1" --display-name="federa lab" >/dev/null
  gcpc iam service-accounts add-iam-policy-binding "$(gcp_sa "$1")" \
    --role=roles/iam.workloadIdentityUser --member="$2" >/dev/null
  echo "  gcp $1 <- $2"
}

cmd_up() {
  [[ -n ${BUCKET:-} ]] || save BUCKET "federa-lab-oidc-$(openssl rand -hex 4)"
  issuers
  accounts

  echo "== S3 issuer bucket $BUCKET"
  if ! awsc s3api head-bucket --bucket "$BUCKET" >/dev/null 2>&1; then
    if [[ $REGION == us-east-1 ]]; then
      awsc s3api create-bucket --bucket "$BUCKET" >/dev/null
    else
      awsc s3api create-bucket --bucket "$BUCKET" --create-bucket-configuration "LocationConstraint=$REGION" >/dev/null
    fi
    awsc s3api put-bucket-tagging --bucket "$BUCKET" --tagging 'TagSet=[{Key=federa-lab,Value=true}]'
    awsc s3api put-public-access-block --bucket "$BUCKET" --public-access-block-configuration \
      BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=false,RestrictPublicBuckets=false
    awsc s3api put-bucket-policy --bucket "$BUCKET" --policy "$(printf '{"Version":"2012-10-17","Statement":[{"Sid":"PublicOIDCDiscovery","Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":["arn:aws:s3:::%s/kind/*","arn:aws:s3:::%s/spire/*"]}]}' "$BUCKET" "$BUCKET")"
  fi

  echo "== kind cluster $CLUSTER (issuer $KIND_ISS)"
  if ! kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
    kind create cluster --name "$CLUSTER" --kubeconfig "$KCFG" --wait 180s --config - <<EOF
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
        value: $KIND_ISS
      - name: service-account-jwks-uri
        value: $KIND_ISS/keys
EOF
  fi
  publish kind "$KIND_ISS" "$(kk get --raw /openid/v1/jwks)"

  echo "== AWS roles (account $ACCOUNT)"
  # The provider accepts both audiences, so a role without an aud condition
  # also accepts tokens minted for Azure: the cross-cloud replay case.
  local kp
  kp=$(provider "$KIND_ISS" "$AWS_AUD" "$AZ_AUD")
  local c
  c=$(printf '{"%s:sub":"system:serviceaccount:payments:api","%s:aud":"%s"}' "$KIND_HOST" "$KIND_HOST" "$AWS_AUD")
  role federa-lab-exact "$(trustdoc "$kp" StringEquals "$c")"
  c=$(printf '{"%s:sub":"system:serviceaccount:*"}' "$KIND_HOST")
  role federa-lab-wildcard "$(trustdoc "$kp" StringLike "$c")"
  # Permissions for 'impact', inert outside the lab: AWSDenyAll plus reading
  # the lab bucket (limited), and iam:PassRole on every role but only to a
  # service that does not exist (privesc, with conditions).
  awsc iam attach-role-policy --role-name federa-lab-exact --policy-arn arn:aws:iam::aws:policy/AWSDenyAll
  awsc iam put-role-policy --role-name federa-lab-exact --policy-name lab-read-issuer --policy-document \
    "$(printf '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::%s/kind/*"}]}' "$BUCKET")"
  awsc iam put-role-policy --role-name federa-lab-wildcard --policy-name lab-passrole --policy-document \
    '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:PassRole","Resource":"*","Condition":{"StringEquals":{"iam:PassedToService":"nothing.federa-lab.invalid"}}}]}'
  echo "  aws permissions: exact limited, wildcard privesc"

  echo "== Azure identities (subscription $AZ_SUB, resource group $RG)"
  azc group create -n "$RG" -l "$LOC" --tags federa-lab=true >/dev/null
  local kv shop
  kv=$(uami federa-lab-kv)
  shop=$(uami federa-lab-shop)
  fic federa-lab-kv kind-payments-api "$KIND_ISS" system:serviceaccount:payments:api
  fic federa-lab-shop kind-shop-other "$KIND_ISS" system:serviceaccount:shop:other
  # Role assignments for 'impact', on the lab resource group only. Reader,
  # because subscriptions often limit by policy which roles can be assigned;
  # shop gets none.
  rbac "$(azc identity show -g "$RG" -n federa-lab-kv --query principalId -o tsv)" Reader

  # An Entra app registration (collected with --azure-apps) with a service
  # principal, so the client credentials flow can issue it a token.
  if [[ -z ${AZ_APP_ID:-} ]]; then
    [[ $(az account show --subscription "$AZ_SUB" --query tenantId -o tsv) == $(az account show --query tenantId -o tsv) ]] ||
      die "the active az account is not in $AZ_SUB's tenant: az ad commands would use the wrong tenant"
    save AZ_APP_ID "$(az ad app create --display-name federa-lab-app --query appId -o tsv)"
  fi
  az ad sp show --id "$AZ_APP_ID" >/dev/null 2>&1 || az ad sp create --id "$AZ_APP_ID" >/dev/null
  if ! az ad app federated-credential list --id "$AZ_APP_ID" --query "[?name=='kind-payments-worker']" -o tsv | grep -q .; then
    az ad app federated-credential create --id "$AZ_APP_ID" --parameters "$(printf '{"name":"kind-payments-worker","issuer":"%s","subject":"system:serviceaccount:payments:worker","audiences":["%s"]}' "$KIND_ISS" "$AZ_AUD")" >/dev/null
  fi
  echo "  azure app federa-lab-app ($AZ_APP_ID) <- system:serviceaccount:payments:worker"
  rbac "$(az ad sp show --id "$AZ_APP_ID" --query id -o tsv)" Reader
  echo "  azure permissions: kv limited, shop none, app limited"

  local gsa=""
  if [[ $GCP_LAB == 1 ]]; then
    [[ -n ${GCP_PROJECT:-} ]] || save GCP_PROJECT "federa-lab-$(openssl rand -hex 4)"
    echo "== GCP project $GCP_PROJECT"
    gcloud projects describe "$GCP_PROJECT" >/dev/null 2>&1 ||
      gcloud projects create "$GCP_PROJECT" --name=federa-lab --labels=federa-lab=true --quiet >/dev/null
    gcpc services enable iam.googleapis.com sts.googleapis.com iamcredentials.googleapis.com >/dev/null
    GCP_NUM=$(gcloud projects describe "$GCP_PROJECT" --format='value(projectNumber)')
    # federa-lab: default audience only, one subject per service account.
    # federa-lab-replay: accepts AWS's audience, and grants the whole pool.
    gcp_pool federa-lab kind "$KIND_ISS"
    gcp_pool federa-lab-replay kind "$KIND_ISS" "$AWS_AUD"
    gcp_bind federa-lab-bq "principal://iam.googleapis.com/$(gcp_pool_path federa-lab)/subject/system:serviceaccount:payments:api"
    gcp_bind federa-lab-pool "principalSet://iam.googleapis.com/$(gcp_pool_path federa-lab-replay)/*"
    gsa=$(gcp_sa federa-lab-bq)
    # Project roles for 'impact' (the project holds nothing else).
    gcpc projects add-iam-policy-binding "$GCP_PROJECT" --member="serviceAccount:$(gcp_sa federa-lab-bq)" \
      --role=roles/storage.objectViewer --condition=None >/dev/null
    gcpc projects add-iam-policy-binding "$GCP_PROJECT" --member="serviceAccount:$(gcp_sa federa-lab-pool)" \
      --role=roles/iam.serviceAccountTokenCreator --condition=None >/dev/null
    echo "  gcp permissions: bq data, pool privesc"
  fi

  echo "== Workloads"
  for ns in payments shop; do kk create namespace "$ns" --dry-run=client -o yaml | kk apply -f - >/dev/null; done
  kk apply -f - >/dev/null <<EOF
apiVersion: v1
kind: ServiceAccount
metadata:
  name: api
  namespace: payments
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::$ACCOUNT:role/federa-lab-exact
    azure.workload.identity/client-id: $kv${gsa:+
    iam.gke.io/gcp-service-account: $gsa}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: worker, namespace: payments}
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: other
  namespace: shop
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::$ACCOUNT:role/federa-lab-wildcard
    azure.workload.identity/client-id: $shop
EOF
  echo "up: done"
  [[ $GCP_LAB == 1 ]] && echo "note: new GCP IAM bindings take a few minutes to apply; a GCP mismatch right after up can be that"
  return 0
}

cmd_spire() {
  [[ -n ${SPIRE_CONTEXT:-} ]] || die "set SPIRE_CONTEXT"
  [[ -n ${SPIFFE_ID:-} ]] || die "set SPIFFE_ID (a SPIFFE ID registered on that server)"
  issuers
  accounts
  save SPIRE_CONTEXT "$SPIRE_CONTEXT"
  save SPIFFE_ID "$SPIFFE_ID"

  if [[ -z ${SPIRE_OLD_REV:-} ]]; then
    save SPIRE_OLD_REV "$(helmk history "$SPIRE_RELEASE" -o json | python3 -c 'import json,sys; print(json.load(sys.stdin)[-1]["revision"])')"
  fi
  local chart
  chart=$(helmk list -f "^$SPIRE_RELEASE\$" -o json | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["chart"])')
  echo "== $SPIRE_CONTEXT: $SPIRE_RELEASE ($chart, rollback target rev $SPIRE_OLD_REV) jwtIssuer -> $SPIRE_ISS"
  helm_retry upgrade "$SPIRE_RELEASE" spire --repo https://spiffe.github.io/helm-charts-hardened/ \
    --version "${chart#spire-}" --reuse-values --set "global.spire.jwtIssuer=$SPIRE_ISS" --wait --timeout 5m
  sk rollout restart statefulset/spire-server >/dev/null
  sk rollout status statefulset/spire-server --timeout 180s >/dev/null

  # JWT authorities of the trust bundle, as a JWKS the clouds accept.
  local jwks
  jwks=$(sk exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server bundle show -format spiffe |
    python3 -c '
import json, sys
b = json.load(sys.stdin)
keys = [{k: v for k, v in key.items() if k not in ("use", "spiffe_sequence")} | {"use": "sig"}
        for key in b["keys"] if key.get("use") == "jwt-svid"]
print(json.dumps({"keys": keys}))')
  publish spire "$SPIRE_ISS" "$jwks"

  echo "== SPIFFE principals for $SPIFFE_ID"
  local sp
  sp=$(provider "$SPIRE_ISS" "$AWS_AUD")
  local c
  c=$(printf '{"%s:sub":"%s","%s:aud":"%s"}' "$SPIRE_HOST" "$SPIFFE_ID" "$SPIRE_HOST" "$AWS_AUD")
  role federa-lab-spiffe "$(trustdoc "$sp" StringEquals "$c")"
  uami federa-lab-spiffe >/dev/null
  fic federa-lab-spiffe spire "$SPIRE_ISS" "$SPIFFE_ID"
  echo "spire: done"
}

# exchange CLOUD PRINCIPAL TOKEN -> ok | denied: reason
exchange() {
  local out
  case $1 in
  aws)
    if out=$(awsc sts assume-role-with-web-identity --role-arn "arn:aws:iam::$ACCOUNT:role/$2" \
      --role-session-name federa-lab --web-identity-token "$3" --query AssumedRoleUser.Arn --output text 2>&1); then
      echo ok
    else
      echo "denied: $(grep -o '(.*)' <<<"$out" | head -1)"
    fi
    ;;
  azure)
    local cid
    if [[ $2 == app-* ]]; then
      cid=$AZ_APP_ID
    else
      cid=$(azc identity show -g "$RG" -n "$2" --query clientId -o tsv)
    fi
    out=$(curl -sS -X POST "https://login.microsoftonline.com/$TENANT/oauth2/v2.0/token" \
      --data-urlencode "client_id=$cid" --data-urlencode scope=https://management.azure.com/.default \
      --data-urlencode grant_type=client_credentials \
      --data-urlencode client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer \
      --data-urlencode "client_assertion=$3")
    if grep -q '"access_token"' <<<"$out"; then echo ok; else
      echo "denied: $(python3 -c 'import json,sys; print(json.load(sys.stdin).get("error_codes"))' <<<"$out")"
    fi
    ;;
  gcp)
    local prov fedtok why=""
    for prov in federa-lab federa-lab-replay; do
      out=$(curl -sS https://sts.googleapis.com/v1/token \
        --data-urlencode grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
        --data-urlencode "audience=//iam.googleapis.com/$(gcp_pool_path "$prov")/providers/kind" \
        --data-urlencode scope=https://www.googleapis.com/auth/cloud-platform \
        --data-urlencode requested_token_type=urn:ietf:params:oauth:token-type:access_token \
        --data-urlencode subject_token_type=urn:ietf:params:oauth:token-type:jwt \
        --data-urlencode "subject_token=$3")
      fedtok=$(python3 -c 'import json,sys; print(json.load(sys.stdin).get("access_token",""))' <<<"$out")
      if [[ -z $fedtok ]]; then
        why+="$prov:sts:$(python3 -c 'import json,sys; print(json.load(sys.stdin).get("error",""))' <<<"$out") "
        continue
      fi
      out=$(curl -sS -X POST -H "Authorization: Bearer $fedtok" -H 'Content-Type: application/json' \
        -d '{"scope":["https://www.googleapis.com/auth/cloud-platform"]}' \
        "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/$2:generateAccessToken")
      if grep -q '"accessToken"' <<<"$out"; then echo ok; return; fi
      why+="$prov:iam:$(python3 -c 'import json,sys; print(json.load(sys.stdin).get("error",{}).get("status",""))' <<<"$out") "
    done
    echo "denied: ${why% }"
    ;;
  esac
}

# predicted JSON PRINCIPAL AUD -> ALLOWED | CONDITIONAL | - (federa's verdict for that audience)
predicted() {
  python3 -c '
import json, sys
data, node, aud = json.loads(sys.argv[1] or "[]"), sys.argv[2], sys.argv[3]
if aud.startswith("https://iam.googleapis.com/") and node.startswith("gcp:"):
    aud = "default"  # federa lists a GCP provider own audience as "default"
for r in (data[0]["results"] if data else []):
    if r["node"] == node and aud in r.get("audiences", []):
        print(r["verdict"]); break
else:
    print("-")' "$1" "$2" "$3"
}

fail=0
compare() { # SOURCE PRINCIPAL AUD PREDICTED ACTUAL
  local want=denied
  [[ $4 == ALLOWED ]] && want=ok
  local mark=ok
  if [[ $4 == CONDITIONAL ]]; then mark="?   "; elif [[ $want == "${5%%:*}" ]]; then mark="ok  "; else mark=FAIL; fail=1; fi
  printf '%s %-34s %-26s %-28s federa=%-11s cloud=%s\n' "$mark" "$1" "$2" "$3" "$4" "$5"
}

cmd_test() {
  issuers
  accounts
  export KUBECONFIG="$KCFG${SPIRE_CONTEXT:+:$HOME/.kube/config}"
  local snap=$OUT/snap-$(date +%Y%m%d-%H%M%S) spire_args=()
  [[ -n ${SPIRE_CONTEXT:-} ]] && spire_args=(--spire-context "$SPIRE_CONTEXT" --spire-issuer "$SPIRE_ISS")
  local gcp_args=() auds=("$AWS_AUD" "$AZ_AUD")
  if [[ -n ${GCP_PROJECT:-} ]]; then
    GCP_NUM=$(gcloud projects describe "$GCP_PROJECT" --format='value(projectNumber)')
    gcp_args=(--gcp-project "$GCP_PROJECT")
    auds+=("https://iam.googleapis.com/$(gcp_pool_path federa-lab)/providers/kind")
  fi
  go build -o bin/federa ./cmd/federa
  echo "== collect -> $snap"
  bin/federa collect -out "$snap" --context "$KCTX" --aws-profile "$AWSP" --azure-subscription "$AZ_SUB" --azure-apps ${gcp_args[@]+"${gcp_args[@]}"} ${spire_args[@]+"${spire_args[@]}"}
  echo "== scan"
  bin/federa scan "$snap" || true

  local principals=(aws:federa-lab-exact aws:federa-lab-wildcard azure:federa-lab-kv azure:federa-lab-shop azure:app-federa-lab-app)
  [[ -n ${GCP_PROJECT:-} ]] && principals+=("gcp:$(gcp_sa federa-lab-bq)" "gcp:$(gcp_sa federa-lab-pool)")
  [[ -n ${SPIRE_CONTEXT:-} ]] && principals+=(aws:federa-lab-spiffe azure:federa-lab-spiffe)

  echo "== can-become vs real exchanges"
  local sa pred aud p tok
  for sa in payments/api payments/worker shop/other; do
    pred=$(bin/federa can-become "$snap" -sa "$KCTX/$sa" -o json 2>/dev/null || true)
    for aud in "${auds[@]}"; do
      tok=$(kk create token "${sa#*/}" -n "${sa%/*}" --audience "$aud" --duration 10m)
      for p in "${principals[@]}"; do
        compare "k8s:$sa" "$p" "$aud" "$(predicted "$pred" "$p" "$aud")" "$(exchange "${p%%:*}" "${p#*:}" "$tok")"
      done
    done
  done

  if [[ -n ${SPIRE_CONTEXT:-} ]]; then
    local id
    for id in "$SPIFFE_ID" "${SPIFFE_ID%/*}/federa-lab-unregistered"; do
      pred=$(bin/federa can-become "$snap" -sa "$id" -o json 2>/dev/null || true)
      for aud in "$AWS_AUD" "$AZ_AUD"; do
        tok=$(sk exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server jwt mint \
          -spiffeID "$id" -audience "$aud" -ttl 10m)
        for p in "${principals[@]}"; do
          compare "$id" "$p" "$aud" "$(predicted "$pred" "$p" "$aud")" "$(exchange "${p%%:*}" "${p#*:}" "$tok")"
        done
      done
    done
  fi
  echo "== impact"
  local imp want got
  imp=$(bin/federa impact "$snap" -min none -o json 2>/dev/null || true)
  for want in aws:federa-lab-exact=limited aws:federa-lab-wildcard=privesc azure:federa-lab-kv=limited \
    azure:federa-lab-shop=none azure:app-federa-lab-app=limited \
    ${GCP_PROJECT:+"gcp:$(gcp_sa federa-lab-bq)=data" "gcp:$(gcp_sa federa-lab-pool)=privesc"}; do
    got=$(jq -r --arg p "${want%=*}" '.[] | select(.principal == $p) | .impact' <<<"$imp")
    if [[ $got == "${want#*=}" ]]; then echo "ok   ${want%=*} impact $got"; else echo "FAIL ${want%=*} impact ${got:-unknown}, want ${want#*=}"; fail=1; fi
  done

  [[ $fail == 0 ]] && echo "CLOUD LAB OK" || { echo "CLOUD LAB: federa and the clouds disagree"; exit 1; }
}

cmd_down() {
  [[ -f $STATE ]] || { echo "nothing to delete"; return; }
  issuers
  accounts
  if [[ -n ${SPIRE_CONTEXT:-} && -n ${SPIRE_OLD_REV:-} ]]; then
    echo "== $SPIRE_CONTEXT: rollback $SPIRE_RELEASE to rev $SPIRE_OLD_REV"
    helm_retry rollback "$SPIRE_RELEASE" "$SPIRE_OLD_REV" --wait --timeout 5m
    sk rollout status statefulset/spire-server --timeout 180s >/dev/null
  fi
  echo "== AWS"
  local r a
  for r in federa-lab-exact federa-lab-wildcard federa-lab-spiffe; do
    for a in $(awsc iam list-attached-role-policies --role-name "$r" --query 'AttachedPolicies[].PolicyArn' --output text 2>/dev/null); do
      awsc iam detach-role-policy --role-name "$r" --policy-arn "$a"
    done
    for a in $(awsc iam list-role-policies --role-name "$r" --query 'PolicyNames' --output text 2>/dev/null); do
      awsc iam delete-role-policy --role-name "$r" --policy-name "$a"
    done
    awsc iam delete-role --role-name "$r" 2>/dev/null && echo "  deleted role $r" || true
  done
  for a in "arn:aws:iam::$ACCOUNT:oidc-provider/$KIND_HOST" "arn:aws:iam::$ACCOUNT:oidc-provider/$SPIRE_HOST"; do
    awsc iam delete-open-id-connect-provider --open-id-connect-provider-arn "$a" 2>/dev/null && echo "  deleted provider ${a#*/}" || true
  done
  if awsc s3api head-bucket --bucket "$BUCKET" >/dev/null 2>&1; then
    awsc s3 rm "s3://$BUCKET" --recursive >/dev/null
    awsc s3api delete-bucket --bucket "$BUCKET"
    echo "  deleted bucket $BUCKET"
  fi
  echo "== Azure"
  if [[ -n ${AZ_APP_ID:-} ]] && az ad app show --id "$AZ_APP_ID" >/dev/null 2>&1; then
    az ad sp delete --id "$AZ_APP_ID" 2>/dev/null || true
    az ad app delete --id "$AZ_APP_ID"
    echo "  deleted app registration federa-lab-app"
  fi
  if [[ $(az group exists -n "$RG" --subscription "$AZ_SUB") == true ]]; then
    azc group delete -n "$RG" --yes
    echo "  deleted resource group $RG"
  fi
  if [[ -n ${GCP_PROJECT:-} ]]; then
    echo "== GCP"
    if gcloud projects describe "$GCP_PROJECT" --format='value(lifecycleState)' 2>/dev/null | grep -qx ACTIVE; then
      gcloud projects delete "$GCP_PROJECT" --quiet
      echo "  deleted project $GCP_PROJECT (pending deletion for 30 days)"
    fi
  fi
  echo "== kind"
  kind delete cluster --name "$CLUSTER" --kubeconfig "$KCFG" >/dev/null 2>&1 || true
  mv "$STATE" "$STATE.deleted-$(date +%s)"
  echo "down: done"
}

case ${1:-} in
up | spire | test | down) "cmd_$1" ;;
*) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
