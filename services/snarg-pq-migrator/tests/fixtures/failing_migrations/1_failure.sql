CREATE TABLE migrator_rollback_probe (
    id BIGINT PRIMARY KEY
);
SELECT 1 / 0;
