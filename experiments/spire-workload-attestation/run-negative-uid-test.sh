#!/usr/bin/env bash
set -euo pipefail

: "${SPIRE_HOME:?Set SPIRE_HOME to the extracted SPIRE 1.16.0 release directory}"
: "${SPIRE_LAB_DIR:?Set SPIRE_LAB_DIR to the running lab directory}"
AGENT="$(cd "$SPIRE_HOME" && pwd)/bin/spire-agent"
SOCKET="/tmp/spire-workload-attestation-agent.sock"
command -v sudo >/dev/null || { echo "sudo is required for the distinct-UID negative test" >&2; exit 2; }
[[ -S "$SOCKET" ]] || { echo "Agent Workload API socket not found: $SOCKET" >&2; exit 2; }

# Permit the unprivileged test process to connect; SPIRE must still deny it
# because its Unix UID has no matching registration entry.
chmod 0666 "$SOCKET"
OUT="$(mktemp -d)"
chmod 0777 "$OUT"
trap 'rm -rf "$OUT"' EXIT
# The checkout/workspace path may not be traversable by the nobody account.
# Copy only the public client binary into a world-traversable temporary directory.
cp "$AGENT" "$OUT/spire-agent"
chmod 0755 "$OUT/spire-agent"

if sudo -n -u nobody -- "$OUT/spire-agent" api fetch x509 -socketPath "$SOCKET" -write "$OUT" >"$OUT/stdout.log" 2>"$OUT/stderr.log"; then
  echo "FAIL: unregistered UID unexpectedly obtained an X.509-SVID" >&2
  exit 1
fi

if ! grep -Eiq 'no identity issued|PermissionDenied' "$OUT/stderr.log"; then
  echo "FAIL: request failed, but not with an attestation/authorization denial:" >&2
  cat "$OUT/stderr.log" >&2
  exit 1
fi
echo "NEGATIVE_UID_ATTESTATION_DENIAL=PASS"
cat "$OUT/stderr.log"
