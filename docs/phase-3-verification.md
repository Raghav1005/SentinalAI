# Phase 3 | Local event processing

The application factory installs these routes only when supplied with
EventEndpoints. See scripts/verify_events.py for fixture wiring. Use
separate service instances per tenant and register each source against an
importer, sensor, adapter and random token digest. Do not take trust,
tenant or role from the payload.

## Intake

POST /v1/events accepts a bearer token and a UUID Idempotency-Key without
browser cookies or query parameters. Submit a UTF-8 JSON array or a CSV
with a header. The bounds are 1 MiB and 1 to 100 records per transaction.
For a Linux source, a minimal sample with an illustrative timestamp is

    [{"timestamp":"2026-12-25T00:00:00Z","event_type":"failed_password","hostname":"demo","source_ip":"192.0.2.1","username":"demo"}]

Use an offset-aware timestamp within 30 days of receipt and no more
than two minutes ahead. See app/events/normalize.py for accepted export
shapes and codes. These adapters cover selected fields from Linux,
Windows, application, firewall, cloud and SIEM exports. They do not
connect to live feeds. The scanner must accept the batch. Messages
are withheld and identifiers keyed. IP addresses remain readable.

A 202 receipt reports accepted, duplicate, collision and backfill counts.
A changed request under the same command key returns 409. Changed content
under a known upstream ID counts as a collision. Events more than two
minutes behind the prior tenant watermark go to backfill review.
More than 2,048 observations in the detection query rolls back the batch
with 429. Processing is synchronous and serialized per tenant.

## Detection and incident access

See the [Phase 0 rule table](SentinelAI-Phase-0.md) and events-v1 in
app/events/detect.py. AUTH-1, AUTH-2, ACCESS-1 and CHANGE-1 can open
incidents. Unknown approval coverage suppresses change decisions.
ACCOUNT-1, ACCESS-2 and RATE-1 remain in shadow mode. Historical
baselines and approved changes must come from trusted context.

Open or investigating episodes with matching family and key can merge
within 15 minutes. Conflicting assignments clear access on merge.
GET /v1/incidents lists visible cases. Append /{id} for detail and
/{id}/events for authorized evidence. Administrators assign analysts
and optional viewers with PATCH /{id}/assignment under /v1/incidents.
Assigned analysts use PATCH /{id}/status with a status and reason code.
Both require a browser session, origin, CSRF token, UUID Idempotency-Key
and If-Match carrying the quoted revision. Refresh after 412.

Events.expire() removes unheld observations after 30 days from receipt
and command receipts after 24 hours. Operators must schedule it.
The fixture does not establish a deletion policy for derived records,
audit history or backups.

## Verification boundary

Run the three commands in README sequentially. The database fixture
checks replay, isolation, evidence, revision conflicts, episode merging
and holds. The service-level scanner is a stub. The HTTPS path exercises
AMSI with synthetic CSV. The evaluation compares four active rule
decisions on each of 20 authored scenarios. It measures regression
coverage only. Validate traffic capacity, false positives, key rotation,
distributed quotas and retention scheduling before real use.
