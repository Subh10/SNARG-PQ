#!/usr/bin/env bash
set -euo pipefail

: "${SPIRE_HOME:?Set SPIRE_HOME to the extracted SPIRE 1.16.0 release directory}"
: "${SPIRE_LAB_DIR:?Set SPIRE_LAB_DIR to the running lab directory}"
AGENT="$(cd "$SPIRE_HOME" && pwd)/bin/spire-agent"
SOCKET="/tmp/spire-workload-attestation-agent.sock"
SECONDS_TO_OBSERVE="${SPIRE_ROTATION_OBSERVE_SECONDS:-100}"
LOG="$SPIRE_LAB_DIR/workload-api-watch.log"

[[ -S "$SOCKET" ]] || { echo "Agent Workload API socket not found: $SOCKET" >&2; exit 2; }
command -v timeout >/dev/null || { echo "timeout is required" >&2; exit 2; }

echo "Watching the Workload API for $SECONDS_TO_OBSERVE seconds."
echo "The lab registration uses a 30-second X.509-SVID TTL."
echo "Output is written to: $LOG"
set +e
timeout --signal=INT "${SECONDS_TO_OBSERVE}s" "$AGENT" api watch -socketPath "$SOCKET" >"$LOG" 2>&1
status=$?
set -e
if [[ "$status" -ne 124 && "$status" -ne 130 && "$status" -ne 0 ]]; then
  echo "Workload API watch exited unexpectedly (status $status); inspect $LOG" >&2
  exit "$status"
fi
if [[ ! -s "$LOG" ]]; then
  echo "No Workload API watch output was captured; rotation is not demonstrated." >&2
  exit 1
fi

updates="$(grep -E '^SVID Valid After:' "$LOG" | sed 's/^[^:]*:[[:space:]]*//' | sort -u | wc -l | tr -d ' ')"
if [[ "$updates" -lt 2 ]]; then
  echo "SVID_ROTATION=NOT_PROVEN (only $updates distinct validity start times)" >&2
  cat "$LOG" >&2
  exit 1
fi
echo "SVID_ROTATION_STREAM_UPDATES=PASS"
echo "DISTINCT_SVID_VALID_AFTER_TIMES=$updates"
echo "The Workload API stream delivered multiple updates with advancing leaf validity windows."
echo "This CLI evidence does not expose leaf DER/PEM per update, so distinct SHA-256 fingerprints are not asserted."
