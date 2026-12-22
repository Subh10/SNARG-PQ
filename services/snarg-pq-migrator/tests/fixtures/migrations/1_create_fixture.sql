CREATE TABLE migrator_fixture_probe (
    id BIGINT PRIMARY KEY,
    note TEXT NOT NULL
);
SELECT pg_sleep(1);
