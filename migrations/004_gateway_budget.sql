-- Apply as the isolated migration administrator. Provision caps separately.
BEGIN;
CREATE ROLE sentinel_budget NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE, CREATE ON SCHEMA sentinel TO sentinel_budget;
GRANT SELECT ON sentinel.memberships TO sentinel_budget;
CREATE POLICY budget_membership ON sentinel.memberships FOR SELECT TO sentinel_budget
USING (active AND role IN ('S','W')
    AND tenant_id = NULLIF(current_setting('app.tenant',true),'')::uuid
    AND actor_id = NULLIF(current_setting('app.actor',true),'')::uuid);

CREATE TABLE sentinel.budget_policy (
    tenant_id uuid PRIMARY KEY,
    request_tokens bigint NOT NULL CHECK (request_tokens > 0),
    request_micro bigint NOT NULL CHECK (request_micro > 0),
    daily_actor_micro bigint NOT NULL CHECK (daily_actor_micro > 0),
    monthly_micro bigint NOT NULL CHECK (monthly_micro > 0),
    monthly_tokens bigint NOT NULL CHECK (monthly_tokens > 0),
    actor_rpm integer NOT NULL CHECK (actor_rpm > 0),
    frozen boolean NOT NULL DEFAULT false
);
CREATE TABLE sentinel.budget_ledger (
    ticket uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES sentinel.budget_policy,
    actor_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    state text NOT NULL CHECK (state IN ('reserved','charged','unknown','released','overrun')),
    max_tokens bigint NOT NULL CHECK (max_tokens > 0),
    max_micro bigint NOT NULL CHECK (max_micro >= 0),
    tokens bigint NOT NULL CHECK (tokens >= 0),
    micro bigint NOT NULL CHECK (micro >= 0)
);
CREATE INDEX budget_window ON sentinel.budget_ledger (tenant_id, created_at);
ALTER TABLE sentinel.budget_policy ENABLE ROW LEVEL SECURITY;
ALTER TABLE sentinel.budget_policy FORCE ROW LEVEL SECURITY;
ALTER TABLE sentinel.budget_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE sentinel.budget_ledger FORCE ROW LEVEL SECURITY;
CREATE POLICY policy_scope ON sentinel.budget_policy TO sentinel_budget
USING (tenant_id = NULLIF(current_setting('app.tenant',true),'')::uuid);
CREATE POLICY ledger_scope ON sentinel.budget_ledger TO sentinel_budget
USING (tenant_id = NULLIF(current_setting('app.tenant',true),'')::uuid)
WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant',true),'')::uuid
        AND actor_id = NULLIF(current_setting('app.actor',true),'')::uuid);
GRANT SELECT, UPDATE(frozen) ON sentinel.budget_policy TO sentinel_budget;
GRANT SELECT, INSERT, UPDATE(state,tokens,micro) ON sentinel.budget_ledger TO sentinel_budget;

CREATE FUNCTION sentinel.budget_change(
    operation text, ref uuid, amount bigint, cost bigint, version_id bigint
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog SET timezone = 'UTC' AS $$
DECLARE
    tenant uuid := NULLIF(current_setting('app.tenant',true),'')::uuid;
    actor uuid := NULLIF(current_setting('app.actor',true),'')::uuid;
    cap sentinel.budget_policy%ROWTYPE;
    prior sentinel.budget_ledger%ROWTYPE;
    instant timestamptz;
    excess boolean;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed'
       OR tenant IS NULL OR actor IS NULL OR ref IS NULL THEN
        RETURN false;
    END IF;
    -- All writers take the same tenant lock before reading or changing totals.
    SELECT * INTO cap FROM sentinel.budget_policy WHERE tenant_id=tenant FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    IF operation = 'reserve' THEN
        IF cap.frozen OR amount IS NULL OR cost IS NULL OR amount <= 0 OR cost < 0
           OR amount > cap.request_tokens OR cost > cap.request_micro
           OR NOT EXISTS (SELECT FROM sentinel.memberships
                          WHERE tenant_id=tenant AND actor_id=actor AND grant_version=version_id)
        THEN RETURN false; END IF;
        instant := clock_timestamp();
        IF EXISTS (
            SELECT 1 FROM sentinel.budget_ledger
            WHERE tenant_id=tenant AND created_at >= least(date_trunc('month',instant),
                                                           instant-interval '60 seconds')
            HAVING count(*) FILTER (WHERE actor_id=actor AND created_at > instant-interval '60 seconds')
                       >= cap.actor_rpm
                OR coalesce(sum(micro) FILTER (WHERE actor_id=actor AND created_at >= date_trunc('day',instant)),0)
                       + cost > cap.daily_actor_micro
                OR coalesce(sum(micro) FILTER (WHERE created_at >= date_trunc('month',instant)),0)
                       + cost > cap.monthly_micro
                OR coalesce(sum(tokens) FILTER (WHERE created_at >= date_trunc('month',instant)),0)
                       + amount > cap.monthly_tokens
        ) THEN RETURN false; END IF;
        INSERT INTO sentinel.budget_ledger(ticket,tenant_id,actor_id,created_at,state,
                                           max_tokens,max_micro,tokens,micro)
        VALUES (ref,tenant,actor,instant,'reserved',amount,cost,amount,cost);
        RETURN true;
    END IF;
    SELECT * INTO prior FROM sentinel.budget_ledger
    WHERE ticket=ref AND actor_id=actor AND tenant_id=tenant AND state='reserved';
    IF NOT FOUND THEN RETURN false; END IF;
    IF operation='release' THEN
        UPDATE sentinel.budget_ledger SET state='released',tokens=0,micro=0 WHERE ticket=ref;
    ELSIF operation='unknown' THEN
        UPDATE sentinel.budget_ledger SET state='unknown' WHERE ticket=ref;
    ELSIF operation IN ('settle','overrun') AND amount > 0 AND cost >= 0 THEN
        excess := operation='overrun' OR amount > prior.max_tokens OR cost > prior.max_micro;
        UPDATE sentinel.budget_ledger SET state=CASE WHEN excess THEN 'overrun' ELSE 'charged' END,
            tokens=amount,micro=cost WHERE ticket=ref;
        IF excess THEN
            UPDATE sentinel.budget_policy SET frozen=true WHERE tenant_id=tenant;
            RETURN false;
        END IF;
    ELSE RETURN false;
    END IF;
    RETURN true;
END;
$$;
ALTER FUNCTION sentinel.budget_change(text,uuid,bigint,bigint,bigint) OWNER TO sentinel_budget;
REVOKE CREATE ON SCHEMA sentinel FROM sentinel_budget;
REVOKE ALL ON FUNCTION sentinel.budget_change(text,uuid,bigint,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sentinel.budget_change(text,uuid,bigint,bigint,bigint) TO sentinel_api;
COMMIT;
