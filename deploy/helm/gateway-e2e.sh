#!/usr/bin/env bash
# REQ: DNS-023 (ADR-306) — zone names from Gateway API routes, on the cluster `e2e.sh` left
# (KEEP=1; the release `telltale` in namespace `telltale`, LoadBalancer from MetalLB, no Gateway
# API CRDs):
#   1. the CRDs are missing: the pod is ready, the zone answers its own record, a name it does not
#      hold is NXDOMAIN (a 404 counts as listed), the controller has exactly the two ClusterRoles;
#   2. the CRDs are installed, a Gateway (the VPN shape: a Hostname, then an IPAddress) and routes
#      are written with the status a controller would write: the route's name answers with the
#      IP, an unaccepted route gives nothing, an edited address and a deleted route show within
#      10 s;
#   3. the CRDs are removed again, so the cluster is clean for any later step.
#
#   E2E_KUBECONFIG=... TOOL=kind deploy/helm/gateway-e2e.sh
#
# Needs kubectl, helm, dig, curl, python3.
set -euo pipefail
cd "$(dirname "$0")/../.."
name="${CLUSTER:-telltale-e2e}"
image="${IMAGE:-ghcr.io/paimonsoror/telltale:edge}"
ns=telltale
tool="${TOOL:-kind}"
export KUBECONFIG="${E2E_KUBECONFIG:?E2E_KUBECONFIG: the kubeconfig e2e.sh kept (KEEP=1)}"
case "$tool" in kind) ctx="kind-$name" ;; k3d) ctx="k3d-$name" ;; *) echo "TOOL must be kind or k3d"; exit 2 ;; esac
k() { kubectl --context "$ctx" "$@"; }
crds=${GATEWAY_API_CRDS:-https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.2.1/standard-install.yaml}
work=$(mktemp -d)
installed=""
cleanup() {
  [[ -n "$installed" ]] && k delete -f "$work/crds.yaml" --ignore-not-found >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
fail() { echo "FAIL: $*"; k -n "$ns" logs telltale-0 --tail=30 || true; exit 1; }

# The image has to know the feature (the pattern of e2e.sh).
schema=$(docker run --rm "$image" config schema 2>/dev/null || true)
if ! grep -q '"gateway_api"' <<<"$schema"; then
  echo "SKIP: $image predates Gateway API names (DNS-023)"
  exit 0
fi
k -n "$ns" get sts telltale >/dev/null 2>&1 || { echo "SKIP: no release 'telltale' in $ns (run e2e.sh with KEEP=1 first)"; exit 0; }

lb=""
for _ in $(seq 30); do
  lb=$(k -n "$ns" get svc telltale-dns -o jsonpath='{.status.loadBalancer.ingress[0].ip}' 2>/dev/null || true)
  [[ -n "$lb" ]] && break
  sleep 2
done
[[ -n "$lb" ]] || fail "no LoadBalancer address"
a() { dig +short +time=2 +tries=1 @"$lb" "$1" A 2>/dev/null | head -n1 || true; }
status() { dig +noall +comments +time=2 +tries=1 @"$lb" "$1" A 2>/dev/null | sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -n1; }
until_a() { # name address seconds
  local got=""
  for _ in $(seq "$3"); do
    got=$(a "$1")
    [[ "$got" == "$2" ]] && return 0
    sleep 1
  done
  fail "$1 answers '$got', not $2"
}
until_status() { # name status seconds
  local got=""
  for _ in $(seq "$3"); do
    got=$(status "$1")
    [[ "$got" == "$2" ]] && return 0
    sleep 1
  done
  fail "$1 is $got, not $2"
}

echo "== 1. the CRDs are missing"
k get crd gateways.gateway.networking.k8s.io >/dev/null 2>&1 \
  && fail "the Gateway API CRDs are installed already: step 1 needs a cluster without them"
helm --kube-context "$ctx" upgrade telltale deploy/helm/telltale -n "$ns" --reuse-values \
  --set kubernetes.gatewayApi.enabled=true \
  --set-string config='[[record]]
name = "e2e.home.arpa"
type = "A"
value = "192.0.2.53"

[[zone]]
name = "gw.home.example"
[zone.kubernetes]
gateway_classes = ["e2e"]
[[zone.record]]
name = "static.gw.home.example"
type = "A"
value = "192.0.2.99"' \
  --wait --timeout 300s >/dev/null || fail "helm upgrade with gatewayApi.enabled"
k -n "$ns" rollout status sts/telltale --timeout=180s >/dev/null || fail "the pod never became ready without the CRDs"
until_a static.gw.home.example 192.0.2.99 60
until_status nothing.gw.home.example NXDOMAIN 30
roles=$(k get clusterrole -o name | grep -c 'telltale-\(workloads\|gateway-api\)$' || true)
[[ "$roles" == 2 ]] || fail "expected the two ClusterRoles, found $roles"
echo "ok (ready, the static name answers, NXDOMAIN for the rest, two ClusterRoles)"

echo "== 2. the CRDs are installed, with a Gateway and routes"
for _ in 1 2 3; do curl -fsSL --max-time 60 -o "$work/crds.yaml" "$crds" && break; sleep 3; done
[[ -s "$work/crds.yaml" ]] || fail "could not download the Gateway API CRDs from $crds"
installed=1
k apply -f "$work/crds.yaml" >/dev/null || fail "applying the Gateway API CRDs"
k wait --for=condition=Established crd/gateways.gateway.networking.k8s.io crd/httproutes.gateway.networking.k8s.io --timeout 60s >/dev/null \
  || fail "the CRDs never became established"
cat <<'EOF' | k apply -f - >/dev/null || fail "creating the Gateway and the routes"
apiVersion: gateway.networking.k8s.io/v1
kind: GatewayClass
metadata: { name: e2e }
spec: { controllerName: example.com/e2e }
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: { name: vpn, namespace: default }
spec:
  gatewayClassName: e2e
  listeners:
    - { name: web, port: 80, protocol: HTTP, hostname: "*.gw.home.example" }
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: { name: app, namespace: default }
spec:
  hostnames: ["app.gw.home.example"]
  parentRefs: [{ name: vpn, namespace: default, sectionName: web }]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: { name: unaccepted, namespace: default }
spec:
  hostnames: ["unaccepted.gw.home.example"]
  parentRefs: [{ name: vpn, namespace: default, sectionName: web }]
EOF
# What a controller writes: the VPN shape lists a Hostname first, then the IP (the IP wins).
k patch gateway vpn -n default --subresource=status --type=merge \
  -p '{"status":{"addresses":[{"type":"Hostname","value":"vpn-gateway.tailnet.example"},{"type":"IPAddress","value":"100.64.0.10"}]}}' >/dev/null \
  || fail "patching the Gateway status"
k patch httproute app -n default --subresource=status --type=merge \
  -p '{"status":{"parents":[{"controllerName":"example.com/e2e","parentRef":{"name":"vpn","namespace":"default","sectionName":"web"},"conditions":[{"type":"Accepted","status":"True","reason":"Accepted","message":"ok","lastTransitionTime":"2024-01-01T00:00:00Z"}]}]}}' >/dev/null \
  || fail "patching the route status"
until_a app.gw.home.example 100.64.0.10 60
until_status unaccepted.gw.home.example NXDOMAIN 10
until_status nothing.gw.home.example NXDOMAIN 10
until_a static.gw.home.example 192.0.2.99 10
echo "ok (the IP of the Gateway, nothing for an unaccepted route or a missing name)"
k patch gateway vpn -n default --subresource=status --type=merge \
  -p '{"status":{"addresses":[{"type":"IPAddress","value":"100.64.0.11"}]}}' >/dev/null || fail "patching the Gateway status again"
until_a app.gw.home.example 100.64.0.11 10
k delete httproute app -n default >/dev/null || fail "deleting the route"
until_status app.gw.home.example NXDOMAIN 10
echo "ok (an edited address and a deleted route show within 10 s)"

echo "== 3. the CRDs are removed again"
k delete -f "$work/crds.yaml" --ignore-not-found >/dev/null || fail "removing the CRDs"
installed=""
echo "PASS ($tool): Gateway API names (CRDs missing, then present; edit and delete followed)"
