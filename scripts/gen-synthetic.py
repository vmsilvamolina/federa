#!/usr/bin/env python3
# Synthetic snapshot for performance tests.
#   gen-synthetic.py OUT CLUSTERS SAS_PER_CLUSTER AWS_ROLES GCP_SAS AZURE_IDENTITIES
# Every 10th SA is annotated; 1 in 7 AWS roles trusts a whole namespace;
# SPIRE has one pod-uid entry per SA (namespace ns0 gets a namespace-wide ID).
import json, os, sys, random
out, C, N, R, G, Z = sys.argv[1], *map(int, sys.argv[2:7])
random.seed(1)
for d in ["k8s","aws","gcp/providers","azure","spire"]: os.makedirs(f"{out}/{d}", exist_ok=True)
iss = lambda c: f"https://oidc.eks.us-east-1.amazonaws.com/id/C{c}"
host = lambda c: iss(c)[8:]
sas = []
for c in range(C):
    lst = []
    for i in range(N):
        ns, name = f"ns{i%200}", f"sa{i}"
        a = {}
        if i % 10 == 0: a["eks.amazonaws.com/role-arn"] = f"arn:aws:iam::1:role/r{i % R}"
        lst.append({"namespace": ns, "name": name, **({"annotations": a} if a else {})})
        sas.append((c, ns, name))
    json.dump({"name": f"c{c}", "issuer": iss(c), "serviceAccounts": lst}, open(f"{out}/k8s/c{c}.json","w"))
def cond(op, sub, aud):
    if op == "StringEquals": return {"StringEquals": {**sub, **aud}}
    return {op: sub, "StringEquals": aud}
for r in range(R):
    c, ns, name = random.choice(sas)
    op, sub = ("StringLike", f"system:serviceaccount:{ns}:*") if r % 7 == 0 else ("StringEquals", f"system:serviceaccount:{ns}:{name}")
    json.dump({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":f"arn:aws:iam::1:oidc-provider/{host(c)}"},
      "Action":"sts:AssumeRoleWithWebIdentity","Condition":cond(op, {f"{host(c)}:sub":sub}, {f"{host(c)}:aud":"sts.amazonaws.com"})}]},
      open(f"{out}/aws/r{r}.json","w"))
for c in range(C):
    json.dump({"name":f"projects/123/locations/global/workloadIdentityPools/c{c}/providers/p","attributeMapping":{"google.subject":"assertion.sub"},
      "oidc":{"issuerUri":iss(c)}}, open(f"{out}/gcp/providers/c{c}.json","w"))
for g in range(G):
    c, ns, name = random.choice(sas)
    json.dump({"bindings":[{"role":"roles/iam.workloadIdentityUser","members":[
      f"principal://iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/c{c}/subject/system:serviceaccount:{ns}:{name}"]}]},
      open(f"{out}/gcp/g{g}.json","w"))
for z in range(Z):
    c, ns, name = random.choice(sas)
    json.dump([{"name":"f","issuer":iss(c),"subject":f"system:serviceaccount:{ns}:{name}","audiences":["api://AzureADTokenExchange"]}], open(f"{out}/azure/z{z}.json","w"))
entries, pods = [], {}
for k, (c, ns, name) in enumerate(sas):
    uid = f"u{k}"
    path = f"/ns/{ns}" if ns == "ns0" else f"/ns/{ns}/sa/{name}"
    entries.append({"id": f"e{k}", "spiffe_id": {"trust_domain": "td", "path": path},
      "parent_id": {"trust_domain": "td", "path": f"/spire/agent/k8s_psat/c{c}/n"}, "selectors": [{"type":"k8s","value":f"pod-uid:{uid}"}]})
    pods[uid] = {"cluster": f"c{c}", "namespace": ns, "serviceAccount": name}
json.dump({"name":"mesh","issuer":"https://spire.example","clusters":[f"c{c}" for c in range(C)],"entries":entries,"pods":pods}, open(f"{out}/spire/mesh.json","w"))
print(f"{len(sas)} SAs, {R} AWS, {G} GCP, {Z} Azure, {len(entries)} SPIRE entries")
