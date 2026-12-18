#!/usr/bin/env bash
set -euo pipefail

: "${SPIRE_HOME:?Set SPIRE_HOME to the extracted SPIRE 1.16.0 release directory}"
SPIRE_HOME="$(cd "$SPIRE_HOME" && pwd)"
SERVER="$SPIRE_HOME/bin/spire-server"
AGENT="$SPIRE_HOME/bin/spire-agent"
SERVER_CONF="$SPIRE_HOME/conf/server/server.conf"
AGENT_CONF="$SPIRE_HOME/conf/agent/agent.conf"

for f in "$SERVER" "$AGENT" "$SERVER_CONF" "$AGENT_CONF"; do
  if [[ ! -e "$f" ]]; then
    echo "Missing expected SPIRE release file: $f" >&2
    exit 2
  fi
done
if [[ "$(uname -s)" != "Linux" || "$(uname -m)" != "x86_64" ]]; then
  echo "This lab script is limited to Linux x86_64; use the official platform quickstart elsewhere." >&2
  exit 2
fi
command -v openssl >/dev/null || { echo "openssl is required" >&2; exit 2; }

LAB_DIR="${SPIRE_LAB_DIR:-$PWD/.spire-workload-attestation-lab}"
mkdir -p "$LAB_DIR"
LAB_DIR="$(cd "$LAB_DIR" && pwd)"
chmod 700 "$LAB_DIR"
if [[ -e "$LAB_DIR/conf" || -e "$LAB_DIR/server-data" || -e "$LAB_DIR/agent-data" ]]; then
  echo "Lab state already exists at $LAB_DIR; choose a fresh SPIRE_LAB_DIR or remove the old lab after stopping its processes." >&2
  exit 2
fi
cp -R "$SPIRE_HOME/conf" "$LAB_DIR/conf"
mkdir -p "$LAB_DIR/server-data" "$LAB_DIR/agent-data" "$LAB_DIR/socket" "$LAB_DIR/data/server"
AGENT_SOCKET="/tmp/spire-workload-attestation-agent.sock"
rm -f "$AGENT_SOCKET"
# Use isolated state paths while preserving the release's sample configuration.
# Use explicit CLI overrides instead of editing release sample defaults; SPIRE defaults
# have changed between releases and may use different data_dir values.


# SPIRE's sample upstream-authority files are referenced relative to the release config tree.
cd "$LAB_DIR"
"$SERVER" run -config "$LAB_DIR/conf/server/server.conf" -dataDir "$LAB_DIR/server-data" -socketPath "$LAB_DIR/socket/server.sock" >"$LAB_DIR/server.log" 2>&1 &
SERVER_PID=$!
echo "$SERVER_PID" > "$LAB_DIR/server.pid"
cleanup_on_error() {
  kill "$SERVER_PID" 2>/dev/null || true
  if [[ -f "$LAB_DIR/agent.pid" ]]; then kill "$(cat "$LAB_DIR/agent.pid")" 2>/dev/null || true; fi
}
trap cleanup_on_error ERR

ready=0
for _ in $(seq 1 30); do
  if "$SERVER" healthcheck -socketPath "$LAB_DIR/socket/server.sock" >/dev/null 2>&1; then ready=1; break; fi
  sleep 1
done
if [[ "$ready" != 1 ]]; then
  echo "SPIRE Server did not become healthy; server log follows:" >&2
  cat "$LAB_DIR/server.log" >&2
  exit 1
fi

TOKEN="$("$SERVER" token generate -socketPath "$LAB_DIR/socket/server.sock" -spiffeID spiffe://example.org/agent/aegis-lab | awk '/Token:/ {print $2}')"
if [[ -z "$TOKEN" ]]; then echo "Failed to generate one-time join token" >&2; exit 1; fi

"$AGENT" run -config "$LAB_DIR/conf/agent/agent.conf" -dataDir "$LAB_DIR/agent-data" -socketPath "$AGENT_SOCKET" -joinToken "$TOKEN" >"$LAB_DIR/agent.log" 2>&1 &
AGENT_PID=$!
echo "$AGENT_PID" > "$LAB_DIR/agent.pid"

ready=0
for _ in $(seq 1 30); do
  if [[ -S "$AGENT_SOCKET" ]] && kill -0 "$AGENT_PID" 2>/dev/null; then ready=1; break; fi
  sleep 1
done
if [[ "$ready" != 1 ]]; then
  echo "SPIRE Agent Workload API socket did not appear; agent log follows:" >&2
  cat "$LAB_DIR/agent.log" >&2
  exit 1
fi

# The join-token attestor assigns its own SPIFFE ID. Do not assume the
# optional token label is the resulting node identity.
AGENT_SPIFFE_ID=""
ready=0
for _ in $(seq 1 30); do
  AGENT_SPIFFE_ID="$(grep 'Node attestation was successful' "$LAB_DIR/agent.log" | sed -E 's/.*spiffe_id="([^"]*)".*/\1/' | head -n1)"
  if [[ -n "$AGENT_SPIFFE_ID" ]] && "$SERVER" agent show -socketPath "$LAB_DIR/socket/server.sock" -spiffeID "$AGENT_SPIFFE_ID" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
if [[ "$ready" != 1 || -z "$AGENT_SPIFFE_ID" ]]; then
  echo "SPIRE Agent did not register its attested node identity; agent log follows:" >&2
  cat "$LAB_DIR/agent.log" >&2
  exit 1
fi

UID_SELECTOR="$(id -u)"
"$SERVER" entry create -socketPath "$LAB_DIR/socket/server.sock" \
  -parentID "$AGENT_SPIFFE_ID" \
  -spiffeID spiffe://example.org/workload/aegis-prototype \
  -selector "unix:uid:$UID_SELECTOR" \
  -x509SVIDTTL 30

# Registration entries are propagated to the agent asynchronously. Retry only the
# read-only Workload API fetch for a bounded window; never create/re-submit entries.
fetch_ok=0
for _ in $(seq 1 15); do
  if "$AGENT" api fetch x509 -socketPath "$AGENT_SOCKET" -write "$LAB_DIR" >"$LAB_DIR/fetch.log" 2>&1; then
    fetch_ok=1
    break
  fi
  sleep 1
done
if [[ "$fetch_ok" != 1 ]]; then
  echo "Workload API did not issue an SVID; fetch and agent diagnostics follow:" >&2
  cat "$LAB_DIR/fetch.log" >&2
  tail -n 120 "$LAB_DIR/agent.log" >&2
  exit 1
fi
CERT="$LAB_DIR/svid.0.pem"
if [[ ! -s "$CERT" ]]; then echo "No SVID certificate was written" >&2; exit 1; fi
URI_SAN="$(openssl x509 -in "$CERT" -noout -ext subjectAltName | tr ',' '\n' | sed -n 's/.*URI:\([^[:space:]]*\).*/\1/p' | head -n1)"
EXPECTED="spiffe://example.org/workload/aegis-prototype"
if [[ "$URI_SAN" != "$EXPECTED" ]]; then
  echo "Unexpected SPIFFE URI SAN: $URI_SAN" >&2
  exit 1
fi

echo "ISSUANCE_SMOKE=PASS"
echo "SPIFFE_ID=$URI_SAN"
openssl x509 -in "$CERT" -noout -fingerprint -sha256 -dates
echo "LAB_DIR=$LAB_DIR"
echo "SERVER_PID=$SERVER_PID"
echo "AGENT_PID=$AGENT_PID"
echo "Cleanup: kill $AGENT_PID $SERVER_PID"
trap - ERR
