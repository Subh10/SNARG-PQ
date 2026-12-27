//! Exact SQLx decoding for PostgreSQL-issued Tenant Assertion v1 context.
//!
//! The SQL query that supplies these columns must project timestamps to exact
//! Unix-epoch microsecond text (for example,
//! `floor(extract(epoch FROM issued_at) * 1000000)::numeric::text`) and
//! `xid8` to decimal text. Do not use floating point, signed bigint casts,
//! JavaScript numbers, or lossy intermediate representations.
//!
//! This module only decodes a row. It does not issue challenges, start or pin
//! transactions, call fixture-only SQL functions, or establish provenance.
//! The caller must obtain the row from the protected production API while
//! retaining the same pinned connection and top-level transaction.

use sqlx::{Row, postgres::PgRow};
use snarg_pq_core::tenant_assertion_v1::IssuedChallengeContext;

#[derive(Debug)]
struct InvalidIssuedChallengeRow(&'static str);

impl std::fmt::Display for InvalidIssuedChallengeRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for InvalidIssuedChallengeRow {}

fn parse_canonical_u64(value: &str, field: &'static str) -> Result<u64, InvalidIssuedChallengeRow> {
    if value.is_empty()
        || !value.bytes().all(|byte| byte.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return Err(InvalidIssuedChallengeRow(field));
    }
    value.parse::<u64>().map_err(|_| InvalidIssuedChallengeRow(field))
}

/// Decode exact DB-projected fields without converting through floating point
/// or a signed integer. The xid8 value remains decimal text until parsed as u64.
pub fn decode_issued_challenge_context(
    issued_at_micros: &str,
    expires_at_micros: &str,
    backend_pid: i32,
    transaction_id: &str,
) -> Result<IssuedChallengeContext, &'static str> {
    let issued = parse_canonical_u64(issued_at_micros, "invalid issued_at_micros")
        .map_err(|error| error.0)?;
    let expires = parse_canonical_u64(expires_at_micros, "invalid expires_at_micros")
        .map_err(|error| error.0)?;
    let xid8 = parse_canonical_u64(transaction_id, "invalid xid8 transaction_id")
        .map_err(|error| error.0)?;
    let pid = u32::try_from(backend_pid)
        .ok()
        .filter(|value| *value != 0)
        .ok_or(InvalidIssuedChallengeRow("invalid backend_pid"))?;

    IssuedChallengeContext::from_unix_micros(issued, expires, pid, xid8)
        .map_err(|_| "invalid database-issued challenge context")
}

/// Decode the named columns of a PostgreSQL row returned by the protected
/// issuance API. Keep the caller's transaction alive and pinned after this call.
pub fn decode_issued_challenge_row(row: &PgRow) -> Result<IssuedChallengeContext, sqlx::Error> {
    let issued: String = row.try_get("issued_at_micros")?;
    let expires: String = row.try_get("expires_at_micros")?;
    let pid: i32 = row.try_get("backend_pid")?;
    let xid8: String = row.try_get("transaction_id")?;

    decode_issued_challenge_context(&issued, &expires, pid, &xid8).map_err(|message| {
        sqlx::Error::Decode(Box::new(InvalidIssuedChallengeRow(message)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ISSUED: &str = "1800000000900000";
    const EXPIRES: &str = "1800000060900000";

    #[test]
    fn decodes_microseconds_and_xid8_above_signed_bigint_max() {
        let context = decode_issued_challenge_context(
            ISSUED,
            EXPIRES,
            4242,
            "18446744073709551615",
        )
        .unwrap();

        assert_eq!(context.issued_at, 1_800_000_000);
        assert_eq!(context.expires_at, 1_800_000_060);
        assert_eq!(context.backend_pid, 4242);
        assert_eq!(context.transaction_id, u64::MAX);
    }

    #[test]
    fn accepts_exact_sixty_second_window_and_preserves_fractional_endpoints() {
        let context = decode_issued_challenge_context(
            "1800000000123456",
            "1800000060123456",
            1,
            "9223372036854775815",
        )
        .unwrap();
        assert_eq!(context.expires_at - context.issued_at, 60);
        assert_eq!(context.transaction_id, 9_223_372_036_854_775_815);
    }

    #[test]
    fn rejects_noncanonical_or_overflowing_decimal_values() {
        for value in ["", "-1", "+1", " 1", "01", "18446744073709551616"] {
            assert!(decode_issued_challenge_context(value, EXPIRES, 4242, "1").is_err());
            assert!(decode_issued_challenge_context(ISSUED, EXPIRES, 4242, value).is_err());
        }
    }

    #[test]
    fn rejects_invalid_pid_and_challenge_windows() {
        assert!(decode_issued_challenge_context(ISSUED, EXPIRES, 0, "1").is_err());
        assert!(decode_issued_challenge_context(ISSUED, EXPIRES, -1, "1").is_err());
        assert!(decode_issued_challenge_context(ISSUED, ISSUED, 4242, "1").is_err());
        assert!(decode_issued_challenge_context(ISSUED, "1800000060900001", 4242, "1").is_err());
    }
}
