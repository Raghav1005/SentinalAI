BEGIN;
-- This table is separate from security_events, the HTTP denial audit sink.
CREATE TABLE sentinel.observation (
    tenant_id uuid NOT NULL, event_id uuid NOT NULL, source_id uuid NOT NULL,
    identity_key text NOT NULL, fingerprint text NOT NULL,
    event_time timestamptz NOT NULL, received_at timestamptz NOT NULL,
    backfill boolean NOT NULL, payload jsonb NOT NULL,
    PRIMARY KEY (tenant_id,event_id), UNIQUE (tenant_id,source_id,identity_key),
    CHECK ((payload->>'tenant_id')::uuid=tenant_id AND (payload->>'event_id')::uuid=event_id)
);
CREATE INDEX observation_time ON sentinel.observation(tenant_id,event_time);
CREATE INDEX observation_expiry ON sentinel.observation(tenant_id,received_at);
CREATE INDEX observation_host ON sentinel.observation(tenant_id,(payload->>'hostname'),event_time);
CREATE INDEX observation_auth ON sentinel.observation(tenant_id,(payload->>'username'),(payload->>'source_ip'),event_time);

CREATE TABLE sentinel.episode (
    tenant_id uuid NOT NULL, incident_id uuid NOT NULL, family text NOT NULL, key_digest text NOT NULL,
    first_at timestamptz NOT NULL, last_at timestamptz NOT NULL,
    risk smallint NOT NULL CHECK (risk BETWEEN 0 AND 100),
    status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','investigating','closed','false_positive','merged')),
    revision bigint NOT NULL DEFAULT 1, analyst uuid, viewer uuid, merged_into uuid,
    PRIMARY KEY (tenant_id,incident_id),
    FOREIGN KEY (tenant_id,analyst) REFERENCES sentinel.memberships,
    FOREIGN KEY (tenant_id,viewer) REFERENCES sentinel.memberships,
    FOREIGN KEY (tenant_id,merged_into) REFERENCES sentinel.episode,
    CHECK (last_at>=first_at AND (status='merged')=(merged_into IS NOT NULL))
);
CREATE INDEX episode_group ON sentinel.episode(tenant_id,family,key_digest,last_at);
CREATE INDEX episode_list ON sentinel.episode(tenant_id,status,last_at,incident_id);

CREATE TABLE sentinel.detection (
    tenant_id uuid NOT NULL, alert_id uuid NOT NULL, incident_id uuid,
    rule_id text NOT NULL, rule_version text NOT NULL, trigger_id uuid NOT NULL,
    key_digest text NOT NULL, triggered_at timestamptz NOT NULL,
    score smallint NOT NULL, confidence text NOT NULL, gaps text[] NOT NULL,
    PRIMARY KEY (tenant_id,alert_id),
    FOREIGN KEY (tenant_id,incident_id) REFERENCES sentinel.episode,
    UNIQUE (tenant_id,rule_id,rule_version,key_digest,trigger_id),
    CHECK ((rule_id IN ('ACCOUNT-1','ACCESS-2','RATE-1'))=(incident_id IS NULL))
);
-- Evidence links outlive expired payloads. Fingerprints allow integrity checks.
CREATE TABLE sentinel.match_event (
    tenant_id uuid NOT NULL, alert_id uuid NOT NULL, event_id uuid NOT NULL, fingerprint text NOT NULL,
    PRIMARY KEY (tenant_id,alert_id,event_id),
    FOREIGN KEY (tenant_id,alert_id) REFERENCES sentinel.detection
);
CREATE INDEX match_by_event ON sentinel.match_event(tenant_id,event_id);
CREATE TABLE sentinel.event_command (
    tenant_id uuid NOT NULL, actor_id uuid NOT NULL, command_id uuid NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    digest text NOT NULL, response jsonb NOT NULL,
    PRIMARY KEY (tenant_id,actor_id,command_id),
    FOREIGN KEY (tenant_id,actor_id) REFERENCES sentinel.memberships
);
CREATE TABLE sentinel.event_history (
    tenant_id uuid NOT NULL, actor_id uuid NOT NULL, action text NOT NULL,
    incident_id uuid, revision bigint, details jsonb NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (tenant_id,actor_id) REFERENCES sentinel.memberships,
    FOREIGN KEY (tenant_id,incident_id) REFERENCES sentinel.episode
);
CREATE TABLE sentinel.event_hold (
    tenant_id uuid NOT NULL, event_id uuid NOT NULL, PRIMARY KEY (tenant_id,event_id),
    FOREIGN KEY (tenant_id,event_id) REFERENCES sentinel.observation
);
CREATE FUNCTION sentinel.event_role(scope_id uuid) RETURNS text
LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $$
    SELECT role FROM sentinel.memberships WHERE tenant_id=scope_id AND active
$$;
REVOKE ALL ON FUNCTION sentinel.event_role(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sentinel.event_role(uuid) TO sentinel_api;
DO $$
DECLARE tbl text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY['observation','episode','detection','match_event',
                                'event_history','event_command','event_hold'] LOOP
        EXECUTE format('ALTER TABLE sentinel.%I ENABLE ROW LEVEL SECURITY',tbl);
        EXECUTE format('ALTER TABLE sentinel.%I FORCE ROW LEVEL SECURITY',tbl);
        EXECUTE format('GRANT SELECT, INSERT ON sentinel.%I TO sentinel_api',tbl);
    END LOOP;
    FOREACH tbl IN ARRAY ARRAY['observation','episode','detection','match_event'] LOOP
        EXECUTE format('CREATE POLICY worker ON sentinel.%I TO sentinel_api
                        USING (sentinel.event_role(tenant_id)=''W'')',tbl);
    END LOOP;
END $$;
GRANT UPDATE ON sentinel.episode TO sentinel_api;
GRANT UPDATE (incident_id,score,confidence,gaps) ON sentinel.detection TO sentinel_api;
GRANT DELETE ON sentinel.observation, sentinel.event_command TO sentinel_api;
REVOKE INSERT ON sentinel.event_hold FROM sentinel_api;
CREATE POLICY hold_read ON sentinel.event_hold FOR SELECT TO sentinel_api
USING (sentinel.event_role(tenant_id)='W');
CREATE POLICY command_scope ON sentinel.event_command FOR SELECT TO sentinel_api
USING (sentinel.event_role(tenant_id) IS NOT NULL AND actor_id=current_setting('app.actor')::uuid);
CREATE POLICY command_append ON sentinel.event_command FOR INSERT TO sentinel_api
WITH CHECK (sentinel.event_role(tenant_id) IS NOT NULL AND actor_id=current_setting('app.actor')::uuid);
CREATE POLICY retention_only ON sentinel.observation AS RESTRICTIVE FOR DELETE TO sentinel_api
USING (received_at < clock_timestamp()-interval '30 days' AND NOT EXISTS
    (SELECT FROM sentinel.event_hold h WHERE (h.tenant_id,h.event_id)=(observation.tenant_id,observation.event_id)));
CREATE POLICY expire_commands ON sentinel.event_command FOR DELETE TO sentinel_api
USING (sentinel.event_role(tenant_id)='W' AND recorded_at < clock_timestamp()-interval '24 hours');
CREATE POLICY history_append ON sentinel.event_history FOR INSERT TO sentinel_api
WITH CHECK (sentinel.event_role(tenant_id) IS NOT NULL AND actor_id=current_setting('app.actor')::uuid);
CREATE POLICY history_read ON sentinel.event_history FOR SELECT TO sentinel_api
USING (sentinel.event_role(tenant_id)='A');
CREATE POLICY summary_read ON sentinel.episode FOR SELECT TO sentinel_api USING (
    sentinel.event_role(tenant_id)='A' OR
    (status<>'merged' AND ((sentinel.event_role(tenant_id)='S' AND analyst=current_setting('app.actor')::uuid)
    OR (sentinel.event_role(tenant_id)='V' AND viewer=current_setting('app.actor')::uuid))));
CREATE POLICY manage_episode ON sentinel.episode FOR UPDATE TO sentinel_api USING (
    sentinel.event_role(tenant_id)='A' OR
    (sentinel.event_role(tenant_id)='S' AND analyst=current_setting('app.actor')::uuid));
CREATE POLICY evidence_alert ON sentinel.detection FOR SELECT TO sentinel_api USING (
    sentinel.event_role(tenant_id)='S' AND EXISTS (SELECT FROM sentinel.episode e
    WHERE (e.tenant_id,e.incident_id)=(detection.tenant_id,detection.incident_id)));
CREATE POLICY evidence_link ON sentinel.match_event FOR SELECT TO sentinel_api USING (
    sentinel.event_role(tenant_id)='S' AND EXISTS (SELECT FROM sentinel.detection d
    WHERE (d.tenant_id,d.alert_id)=(match_event.tenant_id,match_event.alert_id)));
CREATE POLICY evidence_read ON sentinel.observation FOR SELECT TO sentinel_api USING (
    sentinel.event_role(tenant_id)='S' AND EXISTS (SELECT FROM sentinel.match_event m
    WHERE (m.tenant_id,m.event_id)=(observation.tenant_id,observation.event_id)));

CREATE FUNCTION sentinel.guard_episode() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE r text := sentinel.event_role(OLD.tenant_id);
BEGIN
    IF NEW.revision<>OLD.revision+1 OR NEW.tenant_id<>OLD.tenant_id OR NEW.incident_id<>OLD.incident_id
       OR (r IN ('A','S') AND (NEW.family,NEW.key_digest,NEW.first_at,NEW.last_at,NEW.risk,NEW.merged_into)
         IS DISTINCT FROM (OLD.family,OLD.key_digest,OLD.first_at,OLD.last_at,OLD.risk,OLD.merged_into))
       OR (r='A' AND NEW.status<>OLD.status)
       OR (r='S' AND (NEW.analyst,NEW.viewer) IS DISTINCT FROM (OLD.analyst,OLD.viewer)) THEN
        RAISE EXCEPTION 'Invalid incident mutation' USING ERRCODE='42501';
    END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION sentinel.guard_episode() FROM PUBLIC;
CREATE TRIGGER restrict_episode BEFORE UPDATE ON sentinel.episode
FOR EACH ROW EXECUTE FUNCTION sentinel.guard_episode();
COMMIT;
