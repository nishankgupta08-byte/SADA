# Data model — Threat Intelligence Expiration and Revocation

**Proposed module-owned PostgreSQL tables only; the checked-in foundation migration does not create these projections.** Shared identity, consent, inbox, incidents, evidence, cases, reviews, outbox and audit remain canonical in [platform storage architecture](../system-architecture/05-database-and-storage-architecture.md). The following module-owned tables add domain projections and reference canonical IDs; never duplicate their source records.

## Proposed tables

intelligence_lifecycle_revisions(revision_id UUID PK, intelligence_id UUID, revision INTEGER, state TEXT, valid_from TIMESTAMPTZ, expires_at TIMESTAMPTZ NULL, reason_code TEXT, source_event_id UUID NULL, created_at TIMESTAMPTZ, UNIQUE(intelligence_id,revision)); intelligence_delivery_states(delivery_state_id UUID PK, intelligence_id UUID, consumer_id UUID, revision INTEGER, state TEXT, last_sent_at TIMESTAMPTZ NULL, acknowledged_at TIMESTAMPTZ NULL)

Column conventions: UUID module primary keys; `BIGINT` Discord snowflakes; UTC `TIMESTAMPTZ`; `BYTEA` for cryptographic digests; `JSONB` only for versioned factor/config snapshots, with validation and bounded size. Add foreign keys to canonical event/evidence/campaign IDs where the owning schema permits; use `ON DELETE RESTRICT` for audit-bearing references. Add `CHECK` constraints for state values, positive counts and valid time ranges. Guild-scoped access paths require indexes beginning with `guild_id` and time/state as appropriate. Unique constraints should include source/revision to make retries idempotent.

## Retention, ownership and migration

The domain module owns these projections; canonical services own shared records. Personal or incident-linked observations require an explicit `retention_until`; aggregate snapshots may outlive source rows only under approved aggregation policy. Expiration and deletion must append shared audit references and reconcile object storage. Corrections create revisions rather than overwriting history. Migrations require empty and previous-version tests, expand/migrate/contract sequencing, rollback/forward plan and tenant isolation review. Exact duration, partitioning and RLS decisions remain open until policy owners approve them.
