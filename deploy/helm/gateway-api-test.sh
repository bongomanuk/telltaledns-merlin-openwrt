#!/usr/bin/env bash
# REQ: DNS-023 (ADR-306). `kubernetes.gatewayApi` with `helm template` only: off by default (the
# render is what it was), a second read-only ClusterRole with exactly the Gateway API resources, the
# controller's credentials, the config table, and the schema.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0
ok() { echo "ok:   $*"; }
bad() { echo "FAIL: $*"; fail=1; }
render() { helm template gw "$here/telltale" -n dns "$@"; }
has() { # label file pattern
  if grep -Eq -- "$3" "$2"; then ok "$1"; else bad "$1 (no match for: $3)"; fi
}
lacks() { # label file pattern
  if grep -Eq -- "$3" "$2"; then bad "$1 (found: $3)"; else ok "$1"; fi
}
# A Secret of the user's own: the generated join secret is random, so two renders would differ.
scaled=(--set mode=scaled --set cluster.bootstrapSecret.existingSecret=join)
on=(--set kubernetes.gatewayApi.enabled=true)
pods=(--set kubernetes.enabled=true --set kubernetes.clusterDns=10.43.0.10)

# 1. Off by default: nothing about Gateways, no ClusterRole, no credentials on the pod.
render > "$tmp/default.yaml"
lacks "default: no Gateway API role" "$tmp/default.yaml" 'gateway.networking.k8s.io'
lacks "default: no ClusterRole" "$tmp/default.yaml" 'kind: ClusterRole'
lacks "default: no gateway_api table in the config" "$tmp/default.yaml" 'kubernetes.gateway_api'
has "default: no credentials mounted" "$tmp/default.yaml" 'automountServiceAccountToken: false'

# 2. Gateway API alone: one ClusterRole (and its binding), read-only, gateways and HTTPRoute.
render "${on[@]}" > "$tmp/gw.yaml"
has "gatewayApi: the ClusterRole" "$tmp/gw.yaml" 'name: gw-telltale-gateway-api'
has "gatewayApi: the API group" "$tmp/gw.yaml" 'apiGroups: \[gateway.networking.k8s.io\]'
has "gatewayApi: gateways and httproutes" "$tmp/gw.yaml" 'resources: \[gateways, httproutes\]'
has "gatewayApi: read-only verbs" "$tmp/gw.yaml" 'verbs: \[get, list, watch\]'
lacks "gatewayApi: no write verb" "$tmp/gw.yaml" 'verbs:.*(create|update|patch|delete)'
lacks "gatewayApi alone: no pods role" "$tmp/gw.yaml" 'resources: \[pods, namespaces\]'
lacks "gatewayApi alone: no CoreDNS route" "$tmp/gw.yaml" 'kubernetes-dns'
has "gatewayApi: the config table" "$tmp/gw.yaml" '\[kubernetes.gateway_api\]'
has "gatewayApi: enabled in the config" "$tmp/gw.yaml" 'routes = \["HTTPRoute"\]'
has "gatewayApi: the controller reads the API" "$tmp/gw.yaml" 'automountServiceAccountToken: true'
n=$(grep -c '^kind: ClusterRole$' "$tmp/gw.yaml" || true)
if [ "$n" = 1 ]; then ok "gatewayApi alone: one ClusterRole"; else bad "gatewayApi alone: $n ClusterRoles"; fi

# 3. GRPCRoute too.
render "${on[@]}" --set 'kubernetes.gatewayApi.routes={HTTPRoute,GRPCRoute}' > "$tmp/grpc.yaml"
has "GRPCRoute: its resource" "$tmp/grpc.yaml" 'resources: \[gateways, httproutes, grpcroutes\]'
has "GRPCRoute: in the config" "$tmp/grpc.yaml" 'routes = \["HTTPRoute", "GRPCRoute"\]'

# 4. Both switches: two ClusterRoles, the first as it was, both tables in the config.
render "${on[@]}" "${pods[@]}" > "$tmp/both.yaml"
n=$(grep -c '^kind: ClusterRole$' "$tmp/both.yaml" || true)
if [ "$n" = 2 ]; then ok "both: two ClusterRoles"; else bad "both: $n ClusterRoles"; fi
has "both: the pods role" "$tmp/both.yaml" 'resources: \[pods, namespaces\]'
has "both: the [kubernetes] table" "$tmp/both.yaml" '^    \[kubernetes\]$'
has "both: the gateway_api table" "$tmp/both.yaml" '^    \[kubernetes.gateway_api\]$'
render "${pods[@]}" > "$tmp/pods.yaml"
lacks "pods only: no Gateway API role" "$tmp/pods.yaml" 'gateway.networking.k8s.io'

# 5. Scaled: resolver pods get no credentials either way.
render "${scaled[@]}" "${on[@]}" --show-only templates/resolvers.yaml > "$tmp/res.yaml"
lacks "scaled: resolver pods mount no credentials" "$tmp/res.yaml" 'automountServiceAccountToken: true'

# 6. The schema refuses another route kind and an unknown key.
if render "${on[@]}" --set 'kubernetes.gatewayApi.routes={TLSRoute}' > /dev/null 2> "$tmp/err"; then
  bad "the schema accepted TLSRoute"
else ok "the schema refuses TLSRoute"; fi
if render --set kubernetes.gatewayApi.nope=1 > /dev/null 2> "$tmp/err"; then
  bad "the schema accepted an unknown key"
else ok "the schema refuses an unknown key"; fi

exit "$fail"
