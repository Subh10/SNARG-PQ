#!/usr/bin/env bash
set -euo pipefail

: "${SPIRE_HOME:?Set SPIRE_HOME to the extracted SPIRE 1.16.0 release directory}"
: "${SPIRE_LAB_DIR:?Set SPIRE_LAB_DIR to the running lab directory}"
SERVER="$(cd "$SPIRE_HOME" && pwd)/bin/spire-server"
AGENT="$(cd "$SPIRE_HOME" && pwd)/bin/spire-agent"
SERVER_SOCKET="$SPIRE_LAB_DIR/socket/server.sock"
AGENT_SOCKET="/tmp/spire-workload-attestation-agent.sock"
SERVER_PID_FILE="$SPIRE_LAB_DIR/server.pid"
AGENT_PID_FILE="$SPIRE_LAB_DIR/agent.pid"
LOG="$SPIRE_LAB_DIR/outage-recovery-watch.log"
BASELINE="$SPIRE_LAB_DIR/outage-pre-recovery-valid-after.txt"
NEW_UPDATES="$SPIRE_LAB_DIR/outage-post-recovery-valid-after.txt"
OUTAGE_SECONDS="${SPIRE_OUTAGE_SECONDS:-12}"
RECOVERY_SECONDS="${SPIRE_RECOVERY_OBSERVE_SECONDS:-75}"

[[ -S "$AGENT_SOCKET" && -f "$SERVER_PID_FILE" && -f "$AGENT_PID_FILE" ]] || {
  echo "A running lab with server.pid and agent.pid is required." >&2; exit 2;
}
server_pid="$(cat "$SERVER_PID_FILE")"
agent_pid="$(cat "$AGENT_PID_FILE")"
kill -0 "$server_pid" 2>/dev/null || { echo "Recorded SPIRE Server is not running." >&2; exit 2; }
kill -0 "$agent_pid" 2>/dev/null || { echo "SPIRE Agent must remain running for this test." >&2; exit 2; }

# Keep one Workload API stream alive across the server interruption.
timeout --signal=INT "$((OUTAGE_SECONDS + RECOVERY_SECONDS + 60))s" "$AGENT" api watch -socketPath "$AGENT_SOCKET" >"$LOG" 2>&1 &
watch_pid=$!
cleanup() {
  kill "$watch_pid" 2>/dev/null || true
}
trap cleanup EXIT
sleep 3

grep -E '^SVID Valid After:' "$LOG" | sed 's/^[^:]*:[[:space:]]*//' | sort -u > "$BASELINE"
if [[ ! -s "$BASELINE" ]]; then
  echo "No initial SVID validity timestamp observed before outage." >&2
  exit 1
fi

echo "Stopping only the SPIRE Server; the Agent and Workload API client remain running."
kill "$server_pid"
for _ in $(seq 1 10); do
  if ! kill -0 "$server_pid" 2>/dev/null; then break; fi
  sleep 1
done
sleep "$OUTAGE_SECONDS"

echo "Restarting SPIRE Server with the same lab data and socket."
# SPIRE's sample SQLite datastore path is relative to the process working
# directory. Match the issuance harness so restart opens the same database.
cd "$SPIRE_LAB_DIR"
"$SERVER" run -config "$SPIRE_LAB_DIR/conf/server/server.conf" \
  -dataDir "$SPIRE_LAB_DIR/server-data" -socketPath "$SERVER_SOCKET" \
  >"$SPIRE_LAB_DIR/server-recovery.log" 2>&1 &
new_server_pid=$!
echo "$new_server_pid" > "$SERVER_PID_FILE"

healthy=0
for _ in $(seq 1 30); do
  if "$SERVER" healthcheck -socketPath "$SERVER_SOCKET" >/dev/null 2>&1; then healthy=1; break; fi
  sleep 1
done
if [[ "$healthy" != 1 ]]; then
  echo "SERVER_RECOVERY=FAIL; server recovery log follows:" >&2
  cat "$SPIRE_LAB_DIR/server-recovery.log" >&2
  exit 1
fi
kill -0 "$agent_pid" 2>/dev/null || {
  echo "Agent did not remain running through server recovery." >&2
  exit 1
}

# Observe long enough for the 30-second lab SVID TTL to produce a fresh
# validity window after recovery, rather than counting pre-outage updates.
sleep "$RECOVERY_SECONDS"
kill -0 "$agent_pid" 2>/dev/null || {
  echo "Agent exited during the post-recovery observation window." >&2
  exit 1
}
set +e
wait "$watch_pid"
watch_status=$?
set -e
trap - EXIT

if [[ ! -s "$LOG" ]]; then
  echo "No continuous Workload API watch output was captured." >&2
  exit 1
fi

grep -E '^SVID Valid After:' "$LOG" | sed 's/^[^:]*:[[:space:]]*//' | sort -u > "$SPIRE_LAB_DIR/outage-all-valid-after.txt"
comm -13 "$BASELINE" "$SPIRE_LAB_DIR/outage-all-valid-after.txt" > "$NEW_UPDATES"
new_count="$(wc -l < "$NEW_UPDATES" | tr -d ' ')"
if [[ "$new_count" -lt 1 ]]; then
  echo "POST_RECOVERY_SVID_UPDATE=NOT_PROVEN (no validity timestamp beyond the pre-outage baseline)" >&2
  cat "$LOG" >&2
  exit 1
fi

echo "SERVER_RECOVERY=PASS"
echo "AGENT_REMAINED_RUNNING=PASS"
echo "WORKLOAD_API_STREAM_CAPTURE=PASS"
echo "PRE_OUTAGE_VALID_AFTER_COUNT=$(wc -l < "$BASELINE" | tr -d ' ')"
echo "POST_RECOVERY_NEW_VALID_AFTER_COUNT=$new_count"
echo "WATCH_EXIT_STATUS=$watch_status"
echo "LIMITATION=This proves server restart and a subsequent Workload API validity-window update only; it does not prove expired-SVID rejection, outage-time dispatch denial, or production revocation freshness."
