#!/usr/bin/env bash
set -euo pipefail

# Disposable OpenBao PKI -> PostgreSQL 16 certificate-authentication spike.
# OpenBao runs in dev mode only inside CI; never use this configuration in production.
# All generated keys and certificates live under /tmp and are destroyed with the runner.

BAO_ADDR="http://127.0.0.1:8200"
BAO_TOKEN="snarg-ci-dev-root-token"
BAO_IMAGE="ghcr.io/openbao/openbao:2.7.4"
WORK="/tmp/snarg-openbao-mtls"
mkdir -p "$WORK"
chmod 0700 "$WORK"

cleanup() {
  docker rm -f snarg-openbao-mtls >/dev/null 2>&1 || true
}
trap cleanup EXIT

if ss -ltnH 'sport = :8200' | grep -q .; then
  echo "Port 8200 is occupied; refusing to test an unknown OpenBao instance."
  exit 1
fi

docker run --detach --name snarg-openbao-mtls --network host \
  --cap-add IPC_LOCK \
  --env BAO_DEV_ROOT_TOKEN_ID="$BAO_TOKEN" \
  --env BAO_DEV_LISTEN_ADDRESS=127.0.0.1:8200 \
  "$BAO_IMAGE"

for attempt in $(seq 1 45); do
  if curl --silent --fail "$BAO_ADDR/v1/sys/health" >/dev/null; then break; fi
  sleep 1
done
curl --silent --show-error --fail "$BAO_ADDR/v1/sys/health" >/dev/null

bao_write() {
  local path="$1" payload="$2" response_file="$WORK/openbao-response.json" http_code
  echo "OpenBao API request: POST /v1/$path" >&2
  if ! http_code="$(curl --silent --show-error \
    --output "$response_file" --write-out '%{http_code}' \
    --header "X-Vault-Token: $BAO_TOKEN" \
    --header "Content-Type: application/json" \
    --request POST --data "$payload" "$BAO_ADDR/v1/$path")"; then
    echo "OpenBao API transport failure for /v1/$path" >&2
    return 1
  fi
  if [[ "$http_code" != 2* ]]; then
    echo "OpenBao API returned HTTP $http_code for /v1/$path:" >&2
    cat "$response_file" >&2
    echo >&2
    return 1
  fi
  cat "$response_file"
}

bao_read() {
  curl --silent --show-error --fail \
    --header "X-Vault-Token: $BAO_TOKEN" "$BAO_ADDR/v1/$1"
}

if ! bao_read "sys/mounts" | jq -e 'has("data") and (.data | has("pki/"))' >/dev/null; then
  bao_write "sys/mounts/pki" '{"type":"pki","config":{"max_lease_ttl":"24h"}}' >/dev/null
fi
bao_write "pki/root/generate/internal" \
  '{"common_name":"SNARG-PQ CI Test Root","ttl":"24h","key_type":"rsa","key_bits":2048}' \
  > "$WORK/root.json"
jq -er '.data.certificate' "$WORK/root.json" > "$WORK/root-ca.pem"

bao_write "pki/roles/snarg-ci" \
  '{"allowed_domains":["localhost","snarg-audit-exporter","other-identity"],"allow_bare_domains":true,"allow_localhost":true,"allow_ip_sans":true,"max_ttl":"1h","key_type":"rsa","key_bits":2048}' >/dev/null

bao_write "pki/issue/snarg-ci" \
  '{"common_name":"localhost","ip_sans":"127.0.0.1","ttl":"1h"}' > "$WORK/server.json"
jq -er '.data.certificate' "$WORK/server.json" > "$WORK/server.crt"
jq -er '.data.private_key' "$WORK/server.json" > "$WORK/server.key"

bao_write "pki/issue/snarg-ci" \
  '{"common_name":"snarg-audit-exporter","ttl":"1h"}' > "$WORK/exporter.json"
jq -er '.data.certificate' "$WORK/exporter.json" > "$WORK/exporter.crt"
jq -er '.data.private_key' "$WORK/exporter.json" > "$WORK/exporter.key"
EXPORTER_SERIAL="$(jq -er '.data.serial_number' "$WORK/exporter.json")"

bao_write "pki/issue/snarg-ci" \
  '{"common_name":"other-identity","ttl":"1h"}' > "$WORK/wrong-identity.json"
jq -er '.data.certificate' "$WORK/wrong-identity.json" > "$WORK/wrong-identity.crt"
jq -er '.data.private_key' "$WORK/wrong-identity.json" > "$WORK/wrong-identity.key"

# A distinct self-signed CA/certificate must not authenticate against the OpenBao CA.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj "/CN=Untrusted CI CA" \
  -keyout "$WORK/wrong-ca.key" -out "$WORK/wrong-ca.crt" >/dev/null 2>&1

PGDATA="$(sudo -u postgres psql -Atqc 'SHOW data_directory')"
sudo install -o postgres -g postgres -m 0644 "$WORK/server.crt" "$PGDATA/snarg-server.crt"
sudo install -o postgres -g postgres -m 0600 "$WORK/server.key" "$PGDATA/snarg-server.key"
sudo install -o postgres -g postgres -m 0644 "$WORK/root-ca.pem" "$PGDATA/snarg-client-ca.pem"

sudo -u postgres psql --no-psqlrc --set ON_ERROR_STOP=1 <<'SQL'
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='snarg_audit_exporter') THEN
    CREATE ROLE snarg_audit_exporter LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
  END IF;
END
$$;
GRANT CONNECT ON DATABASE snarg_pgsodium_smoke TO snarg_audit_exporter;
CREATE SCHEMA IF NOT EXISTS audit_exporter_acl_fixture AUTHORIZATION postgres;
CREATE TABLE IF NOT EXISTS audit_exporter_acl_fixture.source_audit (event_id bigint PRIMARY KEY, payload text NOT NULL);
REVOKE ALL ON SCHEMA audit_exporter_acl_fixture FROM PUBLIC, snarg_audit_exporter;
REVOKE ALL ON TABLE audit_exporter_acl_fixture.source_audit FROM PUBLIC, snarg_audit_exporter;
SQL

sudo -u postgres psql --no-psqlrc --set ON_ERROR_STOP=1 \
  --command="ALTER SYSTEM SET ssl = 'on'" \
  --command="ALTER SYSTEM SET ssl_cert_file = 'snarg-server.crt'" \
  --command="ALTER SYSTEM SET ssl_key_file = 'snarg-server.key'" \
  --command="ALTER SYSTEM SET ssl_ca_file = 'snarg-client-ca.pem'" \
  --command="ALTER SYSTEM RESET ssl_crl_file"

PG_HBA="$(sudo -u postgres psql -Atqc 'SHOW hba_file')"
PG_IDENT="$(sudo -u postgres psql -Atqc 'SHOW ident_file')"
printf '%s\n' 'snarg_exporter_map snarg-audit-exporter snarg_audit_exporter' | sudo tee -a "$PG_IDENT" >/dev/null
sudo sed -i '1ihostssl snarg_pgsodium_smoke snarg_audit_exporter 127.0.0.1/32 cert map=snarg_exporter_map' "$PG_HBA"
sudo pg_ctlcluster 16 main restart

export PGHOST=127.0.0.1 PGPORT=5432 PGDATABASE=snarg_pgsodium_smoke PGUSER=snarg_audit_exporter
export PGSSLMODE=verify-ca PGSSLROOTCERT="$WORK/root-ca.pem"
export PGSSLCERT="$WORK/exporter.crt" PGSSLKEY="$WORK/exporter.key"
chmod 0600 "$WORK"/*.key

# Valid OpenBao-issued certificate maps CN exactly to the dedicated PostgreSQL login.
psql --no-psqlrc --set ON_ERROR_STOP=1 -Atqc \
  "SELECT current_user" | grep -Fx "snarg_audit_exporter"

# Assert the authenticated login is constrained and has no source-table access.
acl_result="$(psql --no-psqlrc --set ON_ERROR_STOP=1 -Atqc "
  SELECT r.rolsuper, r.rolcreatedb, r.rolcreaterole, r.rolreplication,
         r.rolbypassrls,
         has_schema_privilege(current_user, (SELECT oid FROM pg_namespace WHERE nspname = 'audit_exporter_acl_fixture'), 'USAGE'),
         has_table_privilege(current_user, (SELECT c.oid FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'audit_exporter_acl_fixture' AND c.relname = 'source_audit'), 'SELECT'),
         has_table_privilege(current_user, (SELECT c.oid FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'audit_exporter_acl_fixture' AND c.relname = 'source_audit'), 'INSERT'),
         has_table_privilege(current_user, (SELECT c.oid FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'audit_exporter_acl_fixture' AND c.relname = 'source_audit'), 'UPDATE'),
         has_table_privilege(current_user, (SELECT c.oid FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'audit_exporter_acl_fixture' AND c.relname = 'source_audit'), 'DELETE'),
         has_table_privilege(current_user, (SELECT c.oid FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'audit_exporter_acl_fixture' AND c.relname = 'source_audit'), 'TRUNCATE')
  FROM pg_roles r WHERE r.rolname = current_user
")"
if [[ "$acl_result" != "f|f|f|f|f|f|f|f|f|f|f" ]]; then
  echo "FAIL: exporter effective role/table privileges are broader than intended: $acl_result"
  exit 1
fi

# An expired certificate must fail even when it chains to the trusted OpenBao CA.
bao_write "pki/issue/snarg-ci" \
  '{"common_name":"snarg-audit-exporter","ttl":"1s"}' > "$WORK/expired.json"
jq -er '.data.certificate' "$WORK/expired.json" > "$WORK/expired.crt"
jq -er '.data.private_key' "$WORK/expired.json" > "$WORK/expired.key"
chmod 0600 "$WORK/expired.key"
sleep 2
if PGSSLCERT="$WORK/expired.crt" PGSSLKEY="$WORK/expired.key" \
   psql --no-psqlrc -Atqc "SELECT 1" >/dev/null 2>&1; then
  echo "FAIL: PostgreSQL accepted an expired client certificate"
  exit 1
fi

# Missing certificate must fail.
if env -u PGSSLCERT -u PGSSLKEY psql --no-psqlrc -Atqc "SELECT 1" >/dev/null 2>&1; then
  echo "FAIL: PostgreSQL accepted a client without a certificate"
  exit 1
fi

# Trusted CA but wrong CN must fail certificate-to-role identity mapping.
if PGSSLCERT="$WORK/wrong-identity.crt" PGSSLKEY="$WORK/wrong-identity.key" \
   psql --no-psqlrc -Atqc "SELECT 1" >/dev/null 2>&1; then
  echo "FAIL: PostgreSQL accepted a certificate with the wrong identity"
  exit 1
fi

# Certificate from an untrusted CA must fail TLS chain verification.
if PGSSLCERT="$WORK/wrong-ca.crt" PGSSLKEY="$WORK/wrong-ca.key" \
   psql --no-psqlrc -Atqc "SELECT 1" >/dev/null 2>&1; then
  echo "FAIL: PostgreSQL accepted a certificate from an untrusted CA"
  exit 1
fi

# Renewal: issue a replacement certificate for the same database identity.
bao_write "pki/issue/snarg-ci" \
  '{"common_name":"snarg-audit-exporter","ttl":"1h"}' > "$WORK/exporter-renewed.json"
jq -er '.data.certificate' "$WORK/exporter-renewed.json" > "$WORK/exporter-renewed.crt"
jq -er '.data.private_key' "$WORK/exporter-renewed.json" > "$WORK/exporter-renewed.key"
RENEWED_SERIAL="$(jq -er '.data.serial_number' "$WORK/exporter-renewed.json")"
chmod 0600 "$WORK/exporter-renewed.key"

# The replacement must authenticate before the original is revoked.
PGSSLCERT="$WORK/exporter-renewed.crt" PGSSLKEY="$WORK/exporter-renewed.key" \
  psql --no-psqlrc --set ON_ERROR_STOP=1 -Atqc "SELECT current_user" |
  grep -Fx "snarg_audit_exporter"

# Revoke the issued exporter certificate, install the resulting CRL, reload,
# and prove that a new connection is rejected. Existing sessions are not retroactively closed.
revoke_payload="$(jq -cn --arg serial "$EXPORTER_SERIAL" '{serial_number: $serial}')"
bao_write "pki/revoke" "$revoke_payload" >/dev/null
bao_read "pki/crl/pem" > "$WORK/client.crl"
sudo install -o postgres -g postgres -m 0644 "$WORK/client.crl" "$PGDATA/snarg-client.crl"
sudo -u postgres psql --no-psqlrc --set ON_ERROR_STOP=1 \
  --command="ALTER SYSTEM SET ssl_crl_file = 'snarg-client.crl'"
sudo pg_ctlcluster 16 main reload
sleep 1
if psql --no-psqlrc -Atqc "SELECT 1" >/dev/null 2>&1; then
  echo "FAIL: PostgreSQL accepted a revoked client certificate after CRL reload"
  exit 1
fi

# The replacement certificate remains usable after the original is revoked.
PGSSLCERT="$WORK/exporter-renewed.crt" PGSSLKEY="$WORK/exporter-renewed.key" \
  psql --no-psqlrc --set ON_ERROR_STOP=1 -Atqc "SELECT current_user" |
  grep -Fx "snarg_audit_exporter"

# CA rollover: create a second OpenBao PKI mount and issue the same exporter identity.
bao_write "sys/mounts/pki-next" '{"type":"pki","config":{"max_lease_ttl":"24h"}}' >/dev/null
bao_write "pki-next/root/generate/internal" \
  '{"common_name":"SNARG-PQ CI Rollover Root","ttl":"24h","key_type":"rsa","key_bits":2048}' \
  > "$WORK/rollover-root.json"
jq -er '.data.certificate' "$WORK/rollover-root.json" > "$WORK/rollover-root-ca.pem"
bao_write "pki-next/roles/snarg-ci" \
  '{"allowed_domains":["snarg-audit-exporter"],"allow_bare_domains":true,"max_ttl":"1h","key_type":"rsa","key_bits":2048}' >/dev/null
bao_write "pki-next/issue/snarg-ci" \
  '{"common_name":"snarg-audit-exporter","ttl":"1h"}' > "$WORK/exporter-rollover.json"
jq -er '.data.certificate' "$WORK/exporter-rollover.json" > "$WORK/exporter-rollover.crt"
jq -er '.data.private_key' "$WORK/exporter-rollover.json" > "$WORK/exporter-rollover.key"
chmod 0600 "$WORK/exporter-rollover.key"

# OpenSSL requires a CRL for each trusted CA while CRL checking is enabled.
# Keep the old CA's revocation list and add the new CA's list during overlap.
bao_read "pki-next/crl/pem" > "$WORK/rollover-client.crl"
{ cat "$WORK/client.crl"; printf '\n'; cat "$WORK/rollover-client.crl"; printf '\n'; } > "$WORK/crl-overlap.pem"
sudo install -o postgres -g postgres -m 0644 "$WORK/crl-overlap.pem" "$PGDATA/snarg-client-crl-overlap.pem"

# Overlap phase: PostgreSQL trusts both CAs and checks both corresponding CRLs.
cat "$WORK/root-ca.pem" "$WORK/rollover-root-ca.pem" > "$WORK/ca-overlap.pem"
sudo install -o postgres -g postgres -m 0644 "$WORK/ca-overlap.pem" "$PGDATA/snarg-client-ca-overlap.pem"
sudo -u postgres psql --no-psqlrc --set ON_ERROR_STOP=1 \
  --command="ALTER SYSTEM SET ssl_ca_file = 'snarg-client-ca-overlap.pem'" \
  --command="ALTER SYSTEM SET ssl_crl_file = 'snarg-client-crl-overlap.pem'"
if ! sudo pg_ctlcluster 16 main restart; then
  echo "PostgreSQL failed to restart during CA overlap; dumping service diagnostics" >&2
  sudo systemctl status postgresql@16-main.service --no-pager >&2 || true
  sudo journalctl -u postgresql@16-main.service -n 100 --no-pager >&2 || true
  sudo tail -n 100 /var/log/postgresql/postgresql-16-main.log >&2 || true
  exit 1
fi
sleep 1
PGSSLCERT="$WORK/exporter-renewed.crt" PGSSLKEY="$WORK/exporter-renewed.key" \
  psql --no-psqlrc --set ON_ERROR_STOP=1 -Atqc "SELECT current_user" |
  grep -Fx "snarg_audit_exporter"
PGSSLCERT="$WORK/exporter-rollover.crt" PGSSLKEY="$WORK/exporter-rollover.key" \
  psql --no-psqlrc --set ON_ERROR_STOP=1 -Atqc "SELECT current_user" |
  grep -Fx "snarg_audit_exporter"

# Cutover phase: trust only the new CA; old-CA certificate must fail, new-CA succeeds.
sudo install -o postgres -g postgres -m 0644 "$WORK/rollover-root-ca.pem" "$PGDATA/snarg-client-ca-next.pem"
sudo install -o postgres -g postgres -m 0644 "$WORK/rollover-client.crl" "$PGDATA/snarg-rollover-client.crl"
sudo -u postgres psql --no-psqlrc --set ON_ERROR_STOP=1 \
  --command="ALTER SYSTEM SET ssl_ca_file = 'snarg-client-ca-next.pem'" \
  --command="ALTER SYSTEM SET ssl_crl_file = 'snarg-rollover-client.crl'"
if ! sudo pg_ctlcluster 16 main restart; then
  echo "PostgreSQL failed to restart during CA cutover; dumping service diagnostics" >&2
  sudo systemctl status postgresql@16-main.service --no-pager >&2 || true
  sudo journalctl -u postgresql@16-main.service -n 100 --no-pager >&2 || true
  sudo tail -n 100 /var/log/postgresql/postgresql-16-main.log >&2 || true
  exit 1
fi
sleep 1
if PGSSLCERT="$WORK/exporter-renewed.crt" PGSSLKEY="$WORK/exporter-renewed.key" \
   psql --no-psqlrc -Atqc "SELECT 1" >/dev/null 2>&1; then
  echo "FAIL: PostgreSQL accepted an old-CA certificate after CA cutover"
  exit 1
fi
PGSSLCERT="$WORK/exporter-rollover.crt" PGSSLKEY="$WORK/exporter-rollover.key" \
  psql --no-psqlrc --set ON_ERROR_STOP=1 -Atqc "SELECT current_user" |
  grep -Fx "snarg_audit_exporter"

echo "PASS: OpenBao 2.7.4 PKI renewal/replacement, old-certificate revocation, CA overlap and cutover; PostgreSQL 16 mTLS positive and negative authentication checks."
