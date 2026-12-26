BEGIN;
CREATE TABLE sentinel.operation_notice (
    tenant_id uuid NOT NULL, notice_id uuid NOT NULL,
    code text NOT NULL CHECK (code IN ('queue_full','queue_delayed','worker_overdue',
        'delivery_failed','budget_frozen','budget_overrun','usage_unconfirmed')),
    opened_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    acknowledged_at timestamptz, resolved_at timestamptz,
    PRIMARY KEY (tenant_id,notice_id)
);
CREATE UNIQUE INDEX one_open_notice ON sentinel.operation_notice(tenant_id,code)
    WHERE resolved_at IS NULL;
CREATE INDEX notice_recent ON sentinel.operation_notice(tenant_id,opened_at DESC,notice_id DESC);
ALTER TABLE sentinel.operation_notice ENABLE ROW LEVEL SECURITY;
ALTER TABLE sentinel.operation_notice FORCE ROW LEVEL SECURITY;
GRANT SELECT,INSERT(tenant_id,notice_id,code),UPDATE(acknowledged_at,resolved_at),DELETE
    ON sentinel.operation_notice TO sentinel_api;
CREATE POLICY operational_admin ON sentinel.operation_notice TO sentinel_api
    USING (sentinel.event_role(tenant_id)='A');
CREATE POLICY notice_retention ON sentinel.operation_notice AS RESTRICTIVE FOR DELETE TO sentinel_api
    USING (resolved_at < statement_timestamp()-interval '30 days');
CREATE POLICY open_notice ON sentinel.operation_notice AS RESTRICTIVE FOR UPDATE TO sentinel_api
    USING (resolved_at IS NULL) WITH CHECK (true);
COMMIT;
