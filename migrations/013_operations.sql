BEGIN;
ALTER TABLE sentinel.investigation_job ADD COLUMN first_started timestamptz,
    ADD COLUMN finished timestamptz;
CREATE FUNCTION sentinel.job_times() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
    IF NEW.status='running' AND OLD.first_started IS NULL THEN
        NEW.first_started := clock_timestamp();
    END IF;
    IF NEW.status IN ('ready','cancelled','failed') AND NEW.status<>OLD.status THEN
        NEW.finished := clock_timestamp();
    END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION sentinel.job_times() FROM PUBLIC;
CREATE TRIGGER capture_job_times BEFORE UPDATE OF status ON sentinel.investigation_job
    FOR EACH ROW EXECUTE FUNCTION sentinel.job_times();
CREATE INDEX job_finished ON sentinel.investigation_job(tenant_id,finished);

CREATE TABLE sentinel.node_measurement (
    tenant_id uuid NOT NULL, run_id uuid NOT NULL, attempt int NOT NULL CHECK (attempt BETWEEN 1 AND 3),
    node text NOT NULL CHECK (node IN ('supervisor','logs','intelligence','correlate','risk','verify','recommend','render')),
    outcome text NOT NULL CHECK (outcome IN ('completed','reused','failed')),
    elapsed_us bigint NOT NULL CHECK (elapsed_us>=0),
    calls int NOT NULL CHECK (calls>=0), unconfirmed int NOT NULL CHECK (unconfirmed BETWEEN 0 AND calls),
    input_tokens bigint NOT NULL CHECK (input_tokens>=0),
    output_tokens bigint NOT NULL CHECK (output_tokens>=0),
    micro_usd bigint NOT NULL CHECK (micro_usd>=0),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(tenant_id,run_id,attempt,node),
    FOREIGN KEY(tenant_id,run_id) REFERENCES sentinel.investigation_job
);
CREATE INDEX node_window ON sentinel.node_measurement(tenant_id,recorded_at);
ALTER TABLE sentinel.node_measurement ENABLE ROW LEVEL SECURITY;
ALTER TABLE sentinel.node_measurement FORCE ROW LEVEL SECURITY;
GRANT INSERT(tenant_id,run_id,attempt,node,outcome,elapsed_us,calls,unconfirmed,input_tokens,output_tokens,micro_usd),
    SELECT, DELETE ON sentinel.node_measurement TO sentinel_api;
CREATE POLICY measure_job ON sentinel.node_measurement FOR INSERT TO sentinel_api WITH CHECK (
    sentinel.event_role(tenant_id) IN ('S','W') AND EXISTS (
        SELECT FROM sentinel.investigation_job j WHERE (j.tenant_id,j.run_id,j.attempt)=
        (node_measurement.tenant_id,node_measurement.run_id,node_measurement.attempt)
        AND j.status='running' AND j.lease_until>clock_timestamp()));
CREATE POLICY old_measurement ON sentinel.node_measurement FOR SELECT TO sentinel_api
    USING (sentinel.event_role(tenant_id)='W' AND recorded_at<statement_timestamp()-interval '30 days');
CREATE POLICY purge_measurement ON sentinel.node_measurement FOR DELETE TO sentinel_api
    USING (sentinel.event_role(tenant_id)='W' AND recorded_at<statement_timestamp()-interval '30 days');

-- Dedicated aggregate reader has no access to reports, prompts, actor IDs in
-- the ledger, event payloads, progress documents or review records.
CREATE ROLE sentinel_metrics NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE, CREATE ON SCHEMA sentinel TO sentinel_metrics;
GRANT SELECT(tenant_id,actor_id,role,active) ON sentinel.memberships TO sentinel_metrics;
CREATE POLICY metric_admin ON sentinel.memberships FOR SELECT TO sentinel_metrics USING (
    tenant_id=NULLIF(current_setting('app.tenant',true),'')::uuid
    AND actor_id=NULLIF(current_setting('app.actor',true),'')::uuid AND active AND role='A');
GRANT SELECT(tenant_id,status,attempt,created_at,first_started,finished,lease_until,expires_at)
    ON sentinel.investigation_job TO sentinel_metrics;
GRANT SELECT(tenant_id,node,outcome,elapsed_us,calls,unconfirmed,input_tokens,output_tokens,micro_usd,recorded_at)
    ON sentinel.node_measurement TO sentinel_metrics;
GRANT SELECT(tenant_id,created_at,state,tokens,micro) ON sentinel.budget_ledger TO sentinel_metrics;
GRANT SELECT(tenant_id,frozen) ON sentinel.budget_policy TO sentinel_metrics;
DO $$
DECLARE tbl text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY['investigation_job','node_measurement','budget_ledger','budget_policy'] LOOP
        EXECUTE format('CREATE POLICY tenant_metrics ON sentinel.%I FOR SELECT TO sentinel_metrics
            USING (tenant_id=NULLIF(current_setting(''app.tenant'',true),'''')::uuid)',tbl);
    END LOOP;
END $$;

CREATE FUNCTION sentinel.operations(minutes integer) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
    instant timestamptz := statement_timestamp();
    cutoff timestamptz;
    pct double precision[] := ARRAY[0.5,0.95,0.99];
    jobs jsonb;
    nodes jsonb;
    billing jsonb;
BEGIN
    IF NOT EXISTS (SELECT FROM sentinel.memberships WHERE role='A') THEN
        RAISE EXCEPTION 'Denied' USING ERRCODE='42501';
    END IF;
    IF minutes IS NULL OR minutes NOT BETWEEN 1 AND 1440 THEN
        RAISE EXCEPTION 'Invalid window';
    END IF;
    cutoff := instant - minutes * interval '1 minute';
    SELECT jsonb_build_object(
        'queued',count(*) FILTER (WHERE status='queued'),
        'running',count(*) FILTER (WHERE status='running'),
        'overdue',count(*) FILTER (WHERE status='running' AND least(lease_until,expires_at)<=instant),
        'oldest_wait_s',coalesce(max(extract(epoch FROM instant-created_at)) FILTER (WHERE status='queued'),0),
        'ready',count(*) FILTER (WHERE status='ready' AND finished>=cutoff),
        'failed',count(*) FILTER (WHERE status='failed' AND finished>=cutoff),
        'cancelled',count(*) FILTER (WHERE status='cancelled' AND finished>=cutoff),
        'retries_on_finished',coalesce(sum(greatest(0,attempt-1)) FILTER (WHERE finished>=cutoff),0),
        'queue_ms',percentile_cont(pct) WITHIN GROUP (ORDER BY extract(epoch FROM first_started-created_at)*1000)
            FILTER (WHERE first_started>=cutoff),
        'completion_ms',percentile_cont(pct) WITHIN GROUP (ORDER BY extract(epoch FROM finished-first_started)*1000)
            FILTER (WHERE finished>=cutoff AND status='ready' AND first_started IS NOT NULL)
    ) INTO jobs FROM sentinel.investigation_job
        WHERE status IN ('queued','running') OR first_started>=cutoff OR finished>=cutoff;
    SELECT coalesce(jsonb_object_agg(node,stats),'{}'::jsonb) INTO nodes FROM (
        SELECT node, jsonb_build_object('samples',count(*),
            'failed',count(*) FILTER (WHERE outcome='failed'),
            'reused',count(*) FILTER (WHERE outcome='reused'),
            'latency_ms',percentile_cont(pct) WITHIN GROUP (ORDER BY elapsed_us/1000.0),
            'calls',sum(calls),'unconfirmed',sum(unconfirmed),'input_tokens',sum(input_tokens),
            'output_tokens',sum(output_tokens),'micro_usd',sum(micro_usd)) stats
        FROM sentinel.node_measurement WHERE recorded_at>=cutoff GROUP BY node
    ) rollup;
    SELECT jsonb_build_object(
        'charged_tokens',coalesce(sum(tokens) FILTER (WHERE state IN ('charged','overrun')),0),
        'charged_micro_usd',coalesce(sum(micro) FILTER (WHERE state IN ('charged','overrun')),0),
        'reserved',count(*) FILTER (WHERE state='reserved'),
        'unknown',count(*) FILTER (WHERE state='unknown'),
        'overruns',count(*) FILTER (WHERE state='overrun'),
        'frozen',(SELECT frozen FROM sentinel.budget_policy)
    ) INTO billing FROM sentinel.budget_ledger WHERE created_at>=cutoff;
    RETURN jsonb_build_object('window_minutes',minutes,'jobs',jobs,'nodes',nodes,'gateway',billing);
END $$;
ALTER FUNCTION sentinel.operations(integer) OWNER TO sentinel_metrics;
REVOKE CREATE ON SCHEMA sentinel FROM sentinel_metrics;
REVOKE ALL ON FUNCTION sentinel.operations(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sentinel.operations(integer) TO sentinel_api;
COMMIT;
