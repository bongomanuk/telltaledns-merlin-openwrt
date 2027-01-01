#!/usr/bin/env bash
# REQ: CLU-003, CLU-004, CLU-005, FLT-004 (ADR-335) — a node that takes over as primary keeps the
# filter it took over until it has a current copy of every list in it. Real processes (a primary and
# an eligible replica, manual failover) and a list source of our own:
#   down      the running replica is promoted through its API while a list's source is unreachable:
#             the list stays blocked on both nodes,
#             through a restart of the new primary; health names the list; when the source answers
#             again the new primary compiles its own snapshot;
#   stale     a node that was primary before is promoted again while a source is unreachable: it
#             does not go back to its old copy; disabling the list releases the filter;
#   failback  the same with every source answering: it refreshes at once, and what the other
#             primary added stays blocked throughout;
#   degraded  a download with no rules, or far fewer than the filter has of the list, doesn't end
#             the wait (a write made meanwhile says so) until the source recovers, or Refresh now
#             has it served again;
#   demoted   a waiting primary that steps down while its config file doesn't parse compiles
#             nothing.
# Usage: deploy/cluster/promotion-lists-e2e.sh [path/to/telltale]   (default: target/debug/telltale)
# E2E_CASE=down|stale|failback|degraded|demoted runs one of them.
set -euo pipefail
B=${1:-target/debug/telltale}
B=$(cd "$(dirname "$B")" && pwd)/$(basename "$B")
E=$(mktemp -d)
P_PID= R_PID= S_PID=
stop_nodes() {
  [ -n "$P_PID" ] && kill "$P_PID" 2>/dev/null && wait "$P_PID" 2>/dev/null || true
  [ -n "$R_PID" ] && kill "$R_PID" 2>/dev/null && wait "$R_PID" 2>/dev/null || true
  P_PID= R_PID=
}
cleanup() {
  stop_nodes
  [ -n "$S_PID" ] && kill "$S_PID" 2>/dev/null && wait "$S_PID" 2>/dev/null || true
  [ "${KEEP:-}" = 1 ] || rm -rf "$E"
}
trap cleanup EXIT
fail() {
  echo "FAIL: $*"
  # Annotations are readable without a token (job logs aren't).
  [ -n "${GITHUB_ACTIONS:-}" ] && echo "::error title=$(basename "$0")::FAIL: $*"
  echo "--- primary log"; tail -30 "$E/p.log" || true
  echo "--- replica log"; tail -30 "$E/r.log" || true
  echo "--- list source log"; tail -15 "$E/source.log" || true
  if [ "${KEEP:-}" = 1 ]; then echo "logs kept in $E"; fi
  exit 1
}

# The list source: files under www/, an ETag per content (304 when it matches), 503 for a list
# with a `<name>.down` file beside it.
cat > "$E/source.py" <<'PY'
import hashlib, http.server, os, sys
root = sys.argv[1]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        path = os.path.join(root, os.path.basename(self.path))
        if os.path.exists(path + ".down"):
            self.send_response(503); self.send_header("content-length", "0"); self.end_headers(); return
        body = open(path, "rb").read()
        tag = '"' + hashlib.sha256(body).hexdigest()[:16] + '"'
        if self.headers.get("if-none-match") == tag:
            self.send_response(304); self.end_headers(); return
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.send_header("etag", tag)
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, fmt, *a):
        sys.stderr.write((fmt % a) + "\n")
http.server.ThreadingHTTPServer(("127.0.0.1", 27890), H).serve_forever()
PY
mkdir -p "$E/www"
python3 "$E/source.py" "$E/www" 2> "$E/source.log" & S_PID=$!

node_config() { # name dns-port api-port metrics-port cluster-port
  cat <<EOF
[node]
name = "$1"
data_dir = "$E/$1"
[[listen]]
proto = "udp"
addr = "127.0.0.1:$2"
[api]
listen = "127.0.0.1:$3"
[telemetry.metrics]
listen = "127.0.0.1:$4"
[cluster]
listen = "127.0.0.1:$5"
EOF
}

cat > "$E/q.py" <<'PY'
import random, socket, struct, sys
port, name = int(sys.argv[1]), sys.argv[2]
q = struct.pack('>HHHHHH', random.randrange(65536), 0x0100, 1, 0, 0, 0)
q += b''.join(bytes([len(l)]) + l.encode() for l in name.split('.')) + b'\0' + struct.pack('>HH', 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(0.5)
try:
    s.sendto(q, ('127.0.0.1', port)); r, _ = s.recvfrom(4096)
except OSError:
    print('TIMEOUT'); sys.exit(0)
print('.'.join(str(b) for b in r[-4:]) if struct.unpack('>H', r[6:8])[0] else '')
PY
q() { python3 "$E/q.py" "$@"; }
P=27801 R=27802 # DNS ports
blocked() { [ "$(q "$1" "$2")" = 0.0.0.0 ]; }
wait_blocked() { # port name seconds
  for _ in $(seq $(($3 * 5))); do blocked "$1" "$2" && return 0; sleep 0.2; done
  return 1
}
stays_blocked() { # port name seconds
  for _ in $(seq $(($3 * 5))); do blocked "$1" "$2" || return 1; sleep 0.2; done
}
field() { python3 -c "import sys,json; d=json.load(sys.stdin); print($1)"; }

start_p() { "$B" run -c "$E/p.toml" >> "$E/p.log" 2>&1 & P_PID=$!; }
start_r() { "$B" run -c "$E/r.toml" >> "$E/r.log" 2>&1 & R_PID=$!; }
stop_p() { [ -n "$P_PID" ] && kill "$P_PID" 2>/dev/null && wait "$P_PID" 2>/dev/null || true; P_PID=; }
stop_r() { [ -n "$R_PID" ] && kill "$R_PID" 2>/dev/null && wait "$R_PID" 2>/dev/null || true; R_PID=; }

# A primary with two URL lists and an inline one, and an eligible replica that follows it.
fresh_cluster() {
  stop_nodes
  rm -rf "$E/p" "$E/r" "$E/p.log" "$E/r.log" "$E/www"/*
  mkdir -p "$E/p" "$E/r"
  printf '||remote.test^\n' > "$E/www/remote.txt"
  printf '||other.test^\n' > "$E/www/other.txt"
  {
    node_config p $P 27851 27881 27841
    cat <<EOF
[filter]
fetch_retries = 0
fetch_timeout_secs = 5
[[upstream]]
name = "nowhere"
url = "udp://127.0.0.1:9"
[[upstream_group]]
name = "default"
members = ["nowhere"]
[[list]]
name = "remote"
url = "http://127.0.0.1:27890/remote.txt"
[[list]]
name = "other"
url = "http://127.0.0.1:27890/other.txt"
[[list]]
name = "p-block"
rules = ["||ads.p.test^"]
EOF
  } > "$E/p.toml"
  node_config r $R 27852 27882 27842 > "$E/r.toml"
  "$B" cluster init --name hold --advertise https://127.0.0.1:27841 -c "$E/p.toml" >/dev/null
  start_p
  wait_blocked $P remote.test 20 || fail "the primary doesn't block with its URL list"
  local t joined=""
  t=$("$B" cluster token create --ttl 10m --eligible -c "$E/p.toml" 2>/dev/null)
  for _ in $(seq 40); do
    "$B" cluster join "$t" --site r --eligible --advertise https://127.0.0.1:27842 -c "$E/r.toml" >/dev/null 2>"$E/join.err" \
      && { joined=1; break; }
    sleep 0.5
  done
  [ -n "$joined" ] || fail "the replica couldn't join: $(cat "$E/join.err")"
  # An administrator made on the primary: the users travel to the replica.
  curl -sf -o /dev/null -H 'content-type: application/json' \
    -d "{\"setupToken\":\"$(cat "$E/p/setup-token")\",\"username\":\"admin\",\"password\":\"e2e-password-123\"}" \
    http://127.0.0.1:27851/api/v1/auth/setup || fail "couldn't set up the primary's admin"
  start_r
  for name in remote.test other.test ads.p.test; do
    wait_blocked $R $name 20 || fail "the replica doesn't block $name"
  done
  # The key that lets the replica be promoted.
  for _ in $(seq 100); do [ -f "$E/r/cluster/ca.key" ] && break; sleep 0.1; done
  [ -f "$E/r/cluster/ca.key" ] || fail "the eligible replica never received the cluster key"
}

# Both nodes stop, then `$1` (p or r) is promoted and starts alone.
promote() {
  stop_p; stop_r
  "$B" cluster promote -c "$E/$1.toml" >/dev/null || fail "couldn't promote $1"
  "start_$1"
}

# The running replica is promoted through its own API, as an operator does it: the node changes
# role and starts its list downloads without a restart. It is refused until the node has seen that
# the primary is gone.
promote_live() { # api-port
  local code=
  login "$1"
  for _ in $(seq 60); do
    code=$(curl -s -o "$E/promote.json" -w '%{http_code}' -b "$E/jar" -H "x-csrf-token: $CSRF" \
      -H 'content-type: application/json' -d '{"password":"e2e-password-123"}' \
      "http://127.0.0.1:$1/api/v1/cluster/promote")
    [ "$code" = 200 ] && return 0
    [ "$code" = 409 ] || break
    sleep 0.5
  done
  fail "couldn't promote through the API: $code $(cat "$E/promote.json")"
}

# A signed-in session on the node whose API is on port $1 (the users are the cluster's).
CSRF=
login() {
  CSRF=""
  for _ in $(seq 40); do
    CSRF=$(curl -sf -c "$E/jar" -H 'content-type: application/json' \
      -d '{"username":"admin","password":"e2e-password-123"}' "http://127.0.0.1:$1/api/v1/auth/login" 2>/dev/null \
      | field 'd["csrfToken"]' 2>/dev/null) && [ -n "$CSRF" ] && return 0
    sleep 0.5
  done
  fail "couldn't sign in on port $1"
}
# The summary of the health reason that says the filter waits for lists ("" without one).
waiting() { # api-port
  curl -sf -b "$E/jar" "http://127.0.0.1:$1/api/v1/system/health" \
    | field 'next((r["summary"] for r in d["reasons"] if r["code"] == "filter_waiting_for_lists"), "")'
}
wait_released() { # api-port
  for _ in $(seq 75); do [ -z "$(waiting "$1")" ] && return 0; sleep 0.2; done
  return 1
}

case_down() {
  echo "== a list source is unreachable when the replica takes over"
  fresh_cluster
  touch "$E/www/remote.txt.down"
  stop_p
  promote_live 27852
  for _ in $(seq 100); do [ -f "$E/r/lists/other.src.zst" ] && break; sleep 0.1; done
  [ -f "$E/r/lists/other.src.zst" ] || fail "the new primary never downloaded the reachable list"
  sleep 6 # past the compile's debounce
  blocked $R remote.test || fail "remote.test is no longer blocked: the new primary compiled without the unreachable list"
  blocked $R other.test && blocked $R ads.p.test || fail "the new primary stopped blocking another list"
  login 27852
  why=$(waiting 27852)
  case "$why" in *remote*) ;; *) fail "health doesn't say the filter waits for the list 'remote' (got '$why')" ;; esac
  grep -q "keeps the filter it took over" "$E/r.log" || fail "the log doesn't say what the new primary waits for"
  echo "ok: still blocked; health: $why"

  echo "== the old primary follows the holding one, and keeps blocking"
  start_p
  wait_blocked $P remote.test 10 || fail "the follower doesn't block remote.test"
  stays_blocked $P remote.test 5 || fail "the node that follows the holding primary stopped blocking remote.test"
  blocked $P ads.p.test || fail "the follower stopped blocking the inline list"
  stop_p
  echo "ok"

  echo "== the new primary restarts while it waits"
  stop_r; start_r
  wait_blocked $R remote.test 10 || fail "remote.test isn't blocked after the restart"
  stays_blocked $R remote.test 6 || fail "the restarted primary compiled without the unreachable list"
  login 27852
  case "$(waiting 27852)" in *remote*) ;; *) fail "the restarted primary no longer says it waits" ;; esac
  echo "ok"

  echo "== while it waits, a changed list doesn't reach the filter; the source answers again and it does"
  printf '||other.test^\n||fresh.test^\n' > "$E/www/other.txt"
  kill -USR1 "$R_PID"
  sleep 5
  blocked $R fresh.test && fail "a new snapshot was compiled while a list is missing"
  blocked $R remote.test || fail "remote.test stopped being blocked on a refresh"
  rm "$E/www/remote.txt.down"
  kill -USR1 "$R_PID"
  wait_blocked $R fresh.test 20 || fail "the new primary didn't compile once the source answered again"
  blocked $R remote.test || fail "remote.test isn't blocked by the new primary's own snapshot"
  wait_released 27852 || fail "health still says the filter waits: $(waiting 27852)"
  grep -q "no list is awaited any more" "$E/r.log" || fail "the log doesn't say the wait is over"
  start_p
  wait_blocked $P fresh.test 20 || fail "the new snapshot didn't reach the follower"
  echo "ok"
}

# The replica takes over, its `remote` list gains a name, and the old primary follows it.
other_primary_adds_a_name() {
  fresh_cluster
  promote r
  for _ in $(seq 100); do [ -f "$E/r/lists/remote.src.zst" ] && break; sleep 0.1; done
  [ -f "$E/r/lists/remote.src.zst" ] || fail "the new primary never downloaded its lists"
  start_p
  printf '||remote.test^\n||fresh.test^\n' > "$E/www/remote.txt"
  sleep 1
  kill -USR1 "$R_PID"
  wait_blocked $R fresh.test 20 || fail "the second primary doesn't block the list's new name"
  wait_blocked $P fresh.test 20 || fail "the first node never received the second primary's snapshot"
}

case_stale() {
  echo "== a node that was primary before is promoted again while a list source is unreachable"
  other_primary_adds_a_name
  touch "$E/www/remote.txt.down"
  promote p
  wait_blocked $P other.test 10 || fail "the promoted node doesn't serve"
  sleep 8 # long enough to compile from what it had stored
  blocked $P fresh.test || fail "fresh.test is no longer blocked: the promoted node went back to its old copy of the list"
  blocked $P remote.test && blocked $P ads.p.test || fail "the promoted node stopped blocking another name"
  start_r
  wait_blocked $R fresh.test 10 || fail "the follower doesn't block fresh.test"
  stays_blocked $R fresh.test 5 || fail "the follower went back to the old copy"
  login 27851
  case "$(waiting 27851)" in *remote*) ;; *) fail "health doesn't name the list it waits for" ;; esac
  echo "ok"

  echo "== disabling the list releases the filter"
  code=$(curl -s -o "$E/put.json" -w '%{http_code}' -b "$E/jar" -X PUT -H "x-csrf-token: $CSRF" \
    -H 'content-type: application/json' -d '{"url":"http://127.0.0.1:27890/remote.txt","enabled":false}' \
    http://127.0.0.1:27851/api/v1/lists/remote)
  [ "$code" = 200 ] || fail "disabling the list answered $code: $(cat "$E/put.json")"
  for _ in $(seq 100); do blocked $P fresh.test || break; sleep 0.2; done
  blocked $P fresh.test && fail "the disabled list still blocks"
  blocked $P other.test && blocked $P ads.p.test || fail "another list stopped blocking"
  wait_released 27851 || fail "health still says the filter waits: $(waiting 27851)"
  echo "ok"
}

case_failback() {
  echo "== a node that was primary before is promoted again with every source answering"
  other_primary_adds_a_name
  promote p
  wait_blocked $P other.test 10 || fail "the promoted node doesn't serve"
  stays_blocked $P fresh.test 12 || fail "fresh.test stopped being blocked: the promoted node compiled its old copy of the list"
  login 27851
  wait_released 27851 || fail "health says the filter waits although every source answers: $(waiting 27851)"
  blocked $P fresh.test || fail "fresh.test stopped being blocked once the promoted node compiled again"
  echo "ok"
}

# `count` block names besides `first` (empty: none).
big_list() { # file first count
  { [ -z "$2" ] || echo "$2"; for i in $(seq 0 $(($3 - 1))); do echo "||n$i.big.test^"; done; } > "$1"
}
# A write through the API on the node whose API is on port $2; the answer is left in put.json.
api_write() { # method api-port path [json]
  local code
  code=$(curl -s -o "$E/put.json" -w '%{http_code}' -b "$E/jar" -X "$1" -H "x-csrf-token: $CSRF" \
    -H 'content-type: application/json' ${4:+-d "$4"} "http://127.0.0.1:$2$3")
  [ "$code" = 200 ] || fail "$1 $3 answered $code: $(cat "$E/put.json")"
}
new_primary_has() { # list
  for _ in $(seq 100); do [ -f "$E/r/lists/$1.src.zst" ] && return 0; sleep 0.1; done
  fail "the new primary never downloaded '$1'"
}

case_degraded() {
  echo "== the source answers the new primary with no rules"
  fresh_cluster
  printf '# temporarily unavailable, try again later\n' > "$E/www/remote.txt"
  stop_p; promote_live 27852
  new_primary_has remote
  stays_blocked $R remote.test 8 || fail "a download with no rules ended the wait"
  login 27852
  case "$(waiting 27852)" in *remote*) ;; *) fail "health doesn't name the list it waits for" ;; esac
  grep -q "far fewer rules" "$E/r.log" || fail "the log doesn't say why the download doesn't count"
  api_write PUT 27852 /api/v1/lists/mine '{"rules":["||mine.test^"]}'
  grep -q "Not in the filter yet" "$E/put.json" || fail "a list added while waiting doesn't say so: $(cat "$E/put.json")"
  printf '||remote.test^\n' > "$E/www/remote.txt"
  kill -USR1 "$R_PID"
  wait_blocked $R mine.test 20 || fail "the new primary didn't compile once the source recovered"
  blocked $R remote.test || fail "remote.test isn't blocked by the new primary's own snapshot"
  wait_released 27852 || fail "health still says the filter waits: $(waiting 27852)"
  echo "ok"

  echo "== a list that really shrank: Refresh now takes it"
  fresh_cluster
  big_list "$E/www/remote.txt" '||remote.test^' 3000
  kill -USR1 "$P_PID"
  wait_blocked $R n2999.big.test 20 || fail "the replica doesn't have the long list"
  big_list "$E/www/remote.txt" '' 100
  stop_p; promote_live 27852
  new_primary_has remote
  stays_blocked $R n2999.big.test 8 || fail "a much shorter download ended the wait"
  blocked $R remote.test || fail "remote.test stopped being blocked"
  login 27852
  api_write POST 27852 /api/v1/lists/remote/refresh
  for _ in $(seq 100); do blocked $R n2999.big.test || break; sleep 0.2; done
  blocked $R n2999.big.test && fail "Refresh now didn't take the shorter list"
  blocked $R n99.big.test || fail "the shorter list isn't blocked"
  wait_released 27852 || fail "health still says the filter waits: $(waiting 27852)"
  echo "ok"
}

case_demoted() {
  echo "== a waiting primary steps down while its config file doesn't parse"
  other_primary_adds_a_name
  touch "$E/www/remote.txt.down"
  promote p
  wait_blocked $P fresh.test 10 || fail "the promoted node doesn't serve"
  start_r
  wait_blocked $R fresh.test 10 || fail "the follower doesn't block fresh.test"
  sleep 4
  login 27851
  case "$(waiting 27851)" in *remote*) ;; *) fail "the promoted node doesn't wait" ;; esac
  compiled=$(grep -c "filter snapshot compiled" "$E/p.log" || true)
  kill -STOP "$P_PID"
  promote_live 27852
  echo 'this is not = = toml' >> "$E/p.toml"
  kill -CONT "$P_PID"
  sleep 14
  grep -q "stepping down" "$E/p.log" || fail "the first node never stepped down"
  grep -q "reload failed" "$E/p.log" || fail "the reload didn't fail: the case tests nothing"
  [ "$(grep -c "filter snapshot compiled" "$E/p.log" || true)" = "$compiled" ] \
    || fail "a node that follows a primary compiled a filter"
  blocked $P fresh.test || fail "the node that stepped down stopped blocking fresh.test"
  echo "ok"
}

case ${E2E_CASE:-all} in
  down) case_down ;;
  stale) case_stale ;;
  failback) case_failback ;;
  degraded) case_degraded ;;
  demoted) case_demoted ;;
  all) case_down; case_stale; case_failback; case_degraded; case_demoted ;;
  *) echo "E2E_CASE must be down, stale, failback, degraded or demoted"; exit 2 ;;
esac
echo "PASS"
