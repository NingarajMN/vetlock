# SQL Migration Checklist

Use the expand-and-contract pattern to ship schema changes with zero downtime.

## Before Merging

1. **Avoid long table locks:** Set `lock_timeout = '2s'` and `statement_timeout = '30s'` at the top of DDL scripts.
2. **Add indexes online:** Use `CREATE INDEX CONCURRENTLY` outside transaction blocks in PostgreSQL.
3. **Add nullable columns first:** Backfill existing rows in small batches (500–5000 rows per commit), then enforce `NOT NULL` using a `NOT VALID` constraint validated separately.
4. **Never drop columns in the same deploy:** Stop reading/writing the column in application code first; drop it in a follow-up migration.
5. **Verify rollbacks:** Test applying forward, rolling back, and re-applying against a disposable staging database using `DATABASE_URL=$DATABASE_URL`.
6. **Review execution plans:** Capture `EXPLAIN (ANALYZE, BUFFERS)` for new queries touching tables over 1M rows.
