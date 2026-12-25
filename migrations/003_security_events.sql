-- Authentication may fail before an authorized tenant is known.
BEGIN;
CREATE ROLE sentinel_event_writer NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA sentinel TO sentinel_event_writer;
CREATE TABLE sentinel.security_events (
    request_id uuid PRIMARY KEY,
    action text NOT NULL CHECK (action IN ('challenge','callback','session','logout')),
    status smallint NOT NULL CHECK (status BETWEEN 100 AND 599),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON sentinel.security_events FROM PUBLIC;
GRANT INSERT (request_id, action, status) ON sentinel.security_events TO sentinel_event_writer;
COMMIT;
