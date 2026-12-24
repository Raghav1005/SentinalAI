# Development security boundary

Use synthetic data only. Do not publish services or attach production credentials.
Keep .env files, local keys, database exports, telemetry and Git bundles outside commits.
Report suspected credential exposure privately to the operator and revoke the affected grant.

## Browser flows

GET /v1/auth/login creates a short-lived browser challenge. GET /v1/auth/callback
consumes it once. GET /v1/me rechecks active membership and returns a CSRF value.
POST /v1/auth/logout requires the exact Origin and X-CSRF-Token. It destroys the
local session before contacting the identity adapter. Never log callback URLs.

The Keycloak adapter uses the pinned issuer, verified HTTPS, PKCE, confidential
client authentication and RS256 ID tokens. It retires the refresh grant at
login. The browser session is local. Signing out does not close all Keycloak
SSO sessions. Verify realm token types, revocation semantics and end-session
behavior in a disposable realm before enabling this adapter.

The factory requires an explicit identity service. The resolver must derive a
unique active grant from verified issuer and subject using trusted server data.
Do not accept tenant, actor, role or grant version from a request. No live resolver
is provisioned yet. Current session storage is volatile and single process only.
Use no proxy header trust. The current peer check assumes a direct connection.

The guardrail pipeline denies missing detectors. No cloud provider, detector
weights, external trace exporter or production tenant is authorized.
