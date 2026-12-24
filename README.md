# SentinelAI

Phase 1 is under development. See IMPLEMENTATION_PROGRESS.md for verification limits.
The FastAPI factory is app.api.create_app. Direct loopback HTTPS only. Browser routes
require an injected identity service and deny login by default. See SECURITY.md.
Do not expose it, trust forwarded headers or enable server access logs containing query strings.
Readiness intentionally returns 503 pending live integrations.

From the project root, only the configuration check runs on the standard library alone.
The tests use dependencies listed in pyproject.toml and the Docker Compose CLI.
The observed Windows environment in docs/local-dependencies.txt is not approved for deployment.

~~~powershell
python scripts/check_dev.py
python -m unittest discover -s tests/unit -v
~~~

The first command runs the preflight in a child process with disposable synthetic credentials.

For provisioned development, export the variables in .env.example and run python -m app.main. No .env file is loaded automatically. Supply an absolute local SENTINEL_SECRET_DIR outside the checkout with access restricted to the application account. Provide separate files named db_password and oidc_client_secret with independently generated URL-safe values (32 to 256 characters, optional final newline). Never serialize settings into logs.

Exit code 0 means configuration passed. Exit code 2 indicates a configuration error. Neither result tests service connectivity. See [the decision record](docs/architecture-decisions/001-local-startup.md).
