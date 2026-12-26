use std::str::FromStr;

use sqlx::{Connection, PgConnection, postgres::PgConnectOptions};

async fn test_connection() -> Option<PgConnection> {
    let url = std::env::var("SNARG_PQ_MIGRATOR_TEST_DATABASE_URL").ok()?;
    let options = PgConnectOptions::from_str(&url).ok()?;
    PgConnection::connect_with(&options).await.ok()
}

/// Exercises PostgreSQL's byte-sensitive C collation independently of the
/// canonical migration. The migration's tenant_id constraint still needs a
/// separate change before opaque non-ASCII tenant IDs are supported.
#[tokio::test]
async fn postgres_c_collation_preserves_exact_identifier_bytes() {
    let Some(mut connection) = test_connection().await else {
        return;
    };

    sqlx::query(
        "CREATE TEMP TABLE snarg_identity_byte_conformance (
            tenant_id TEXT COLLATE \"C\" NOT NULL,
            issuer TEXT COLLATE \"C\" NOT NULL,
            subject TEXT COLLATE \"C\" NOT NULL,
            PRIMARY KEY (tenant_id, issuer, subject)
        ) ON COMMIT PRESERVE ROWS",
    )
    .execute(&mut connection)
    .await
    .expect("create isolated byte-sensitive conformance table");

    let nfc = "\u{00e9}";
    let nfd = "e\u{0301}";
    assert_ne!(nfc.as_bytes(), nfd.as_bytes());

    for (tenant_id, issuer, subject) in [
        ("Tenant-A", "https://issuer.example", nfc),
        ("tenant-a", "https://issuer.example", nfc),
        ("Tenant-A", "https://ISSUER.example", nfc),
        ("Tenant-A", "https://issuer.example", nfd),
        (" Tenant-A", "https://issuer.example", nfc),
    ] {
        sqlx::query(
            "INSERT INTO snarg_identity_byte_conformance
             (tenant_id, issuer, subject) VALUES ($1, $2, $3)",
        )
        .bind(tenant_id)
        .bind(issuer)
        .bind(subject)
        .execute(&mut connection)
        .await
        .expect("distinct exact-byte identifier tuple must remain distinct");
    }

    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM snarg_identity_byte_conformance")
        .fetch_one(&mut connection)
        .await
        .expect("count exact-byte identity tuples");
    assert_eq!(rows, 5);

    let exact_match: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM snarg_identity_byte_conformance
         WHERE tenant_id = $1 AND issuer = $2 AND subject = $3",
    )
    .bind("Tenant-A")
    .bind("https://issuer.example")
    .bind(nfc)
    .fetch_one(&mut connection)
    .await
    .expect("perform exact identity lookup");
    assert_eq!(exact_match, 1, "lookup must match only the exact tuple");

    let normalized_match: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM snarg_identity_byte_conformance
         WHERE tenant_id = $1 AND issuer = $2 AND subject = $3",
    )
    .bind("Tenant-A")
    .bind("https://issuer.example")
    .bind("e\u{0301}")
    .fetch_one(&mut connection)
    .await
    .expect("look up NFD subject without normalization");
    assert_eq!(
        normalized_match, 1,
        "NFD lookup must not collapse into the NFC subject"
    );

    let distinct_bytes: bool =
        sqlx::query_scalar("SELECT convert_to($1, 'UTF8') <> convert_to($2, 'UTF8')")
            .bind(nfc)
            .bind(nfd)
            .fetch_one(&mut connection)
            .await
            .expect("compare original UTF-8 identifier bytes");
    assert!(distinct_bytes);

    connection
        .close()
        .await
        .expect("close PostgreSQL conformance connection");
}
