//! Trusted resolution of the active tenant OpenBao Transit key reference.
//!
//! Tenant identity comes exclusively from PostgreSQL session_user through the
//! SECURITY DEFINER current_tenant_id() resolver. Callers cannot supply a
//! tenant ID, provider, key ID, or key version to this lookup.

use reqwest::Url;
use sqlx::{PgPool, Row};
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedOpenBaoKey {
    pub tenant_id: String,
    pub database_login: String,
    pub key_id: Uuid,
    pub key_version: u32,
    pub transit_mount: String,
    pub key_name: String,
}

/// Resolve the single active OpenBao key for the authenticated PostgreSQL
/// LOGIN. The caller must obtain the OpenBao token from its workload identity
/// mechanism separately; credentials are never read from PostgreSQL.
pub async fn resolve_active_openbao_key(
    pool: &PgPool,
    expected_database_login: &str,
) -> Result<ResolvedOpenBaoKey, String> {
    if expected_database_login.trim().is_empty() {
        return Err("expected PostgreSQL LOGIN must not be empty".into());
    }

    let mut tx = pool.begin().await
        .map_err(|_| "could not begin trusted tenant key lookup")?;
    sqlx::query("SET LOCAL ROLE snarg_tenant_runtime")
        .execute(&mut *tx).await
        .map_err(|_| "could not assume tenant runtime role")?;
    sqlx::query("SET LOCAL statement_timeout = '2000ms'")
        .execute(&mut *tx).await
        .map_err(|_| "could not set tenant key lookup timeout")?;

    let row = sqlx::query(
        r#"
        SELECT session_user::text AS database_login,
               aegis_authority.current_tenant_id() AS tenant_id,
               key_id, key_version, provider, key_reference
          FROM aegis_authority.tenant_evidence_encryption_keys
         WHERE state = 'active'
           AND tenant_id = aegis_authority.current_tenant_id()
         ORDER BY created_at DESC, key_id
         LIMIT 2
        "#
    )
    .fetch_all(&mut *tx).await
    .map_err(|_| "trusted tenant key lookup failed")?;

    if row.len() != 1 {
        return Err("tenant must have exactly one visible active evidence key".into());
    }
    let record = &row[0];
    let login: String = record.try_get("database_login")
        .map_err(|_| "database LOGIN identity is unavailable")?;
    let tenant_id: Option<String> = record.try_get("tenant_id")
        .map_err(|_| "trusted tenant identity is unavailable")?;
    if login != expected_database_login {
        return Err("authenticated PostgreSQL LOGIN does not match the configured workload identity".into());
    }
    let tenant_id = tenant_id.filter(|v| !v.trim().is_empty())
        .ok_or("authenticated PostgreSQL LOGIN has no enabled tenant mapping")?;
    let provider: String = record.try_get("provider")
        .map_err(|_| "key provider metadata is unavailable")?;
    if provider != "openbao_transit" {
        return Err("active tenant evidence key is not registered for OpenBao Transit".into());
    }
    let key_id: Uuid = record.try_get("key_id")
        .map_err(|_| "key identifier is unavailable")?;
    let key_version: i32 = record.try_get("key_version")
        .map_err(|_| "key version is unavailable")?;
    if key_id.is_nil() || key_version <= 0 {
        return Err("active tenant evidence key metadata is invalid".into());
    }
    let key_reference: String = record.try_get("key_reference")
        .map_err(|_| "key reference is unavailable")?;
    let (transit_mount, key_name) = parse_openbao_key_reference(&key_reference)?;

    tx.commit().await.map_err(|_| "could not complete trusted tenant key lookup")?;
    Ok(ResolvedOpenBaoKey {
        tenant_id,
        database_login: login,
        key_id,
        key_version: key_version as u32,
        transit_mount,
        key_name,
    })
}

/// Parse only the non-secret canonical reference form
/// openbao-transit://<mount>/<key-name>.
fn parse_openbao_key_reference(reference: &str) -> Result<(String, String), String> {
    let url = Url::parse(reference).map_err(|_| "invalid OpenBao Transit key reference")?;
    if url.scheme() != "openbao-transit"
        || url.username() != ""
        || url.password().is_some()
        || url.port().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("OpenBao Transit key reference contains unsupported components".into());
    }
    let mount = url.host_str().ok_or("OpenBao Transit mount is missing")?;
    let key_name = url.path().strip_prefix('/')
        .ok_or("OpenBao Transit key name is missing")?;
    if !valid_segment(mount) || !valid_segment(key_name) {
        return Err("OpenBao Transit mount and key must be simple path segments".into());
    }
    Ok((mount.to_owned(), key_name.to_owned()))
}

fn valid_segment(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_canonical_reference() {
        assert_eq!(
            parse_openbao_key_reference("openbao-transit://transit/tenant_a_evidence").unwrap(),
            ("transit".into(), "tenant_a_evidence".into())
        );
    }

    #[test]
    fn rejects_credentials_queries_fragments_and_path_injection() {
        for invalid in [
            "https://transit/tenant-key",
            "openbao-transit://user@transit/tenant-key",
            "openbao-transit://transit/tenant/key",
            "openbao-transit://transit/../other",
            "openbao-transit://transit/tenant?token=secret",
            "openbao-transit://transit/tenant#fragment",
        ] {
            assert!(parse_openbao_key_reference(invalid).is_err(), "{invalid}");
        }
    }
}
