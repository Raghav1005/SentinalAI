"""Local development configuration. No filesystem access at import time."""

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path


class ConfigurationError(ValueError):
    """Safe for startup diagnostics. Never include input values or file paths."""


@dataclass(frozen=True, slots=True)
class Settings:
    environment: str
    origin: str
    issuer: str
    audience: str
    db_host: str
    db_password: str = field(repr=False)
    oidc_client_secret: str = field(repr=False)


_ALLOWED = {
    "SENTINEL_ENV": {"development"},
    "SENTINEL_ORIGIN": {"https://localhost:8443"},
    "SENTINEL_ISSUER": {"https://localhost:8443/realms/sentinelai"},
    "SENTINEL_AUDIENCE": {"sentinelai-api"},
    "SENTINEL_DB_HOST": {"postgres", "127.0.0.1"},
}
_DIRECTORY = "SENTINEL_SECRET_DIR"


def _read_secret(directory: Path, name: str) -> str:
    path = directory / name
    try:
        if not path.is_file() or path.is_symlink():
            raise ConfigurationError(f"Missing or unsafe {name} file")
        with path.open("rb") as stream:
            raw = stream.read(259)
    except (OSError, ValueError):
        raise ConfigurationError(f"Cannot read {name} file") from None

    # Accept one terminal newline from provisioning tools, never embedded lines.
    if not re.fullmatch(rb"[A-Za-z0-9_-]{32,256}(?:\r?\n)?", raw):
        raise ConfigurationError(f"Invalid {name} format")
    value = raw.splitlines()[0].decode("ascii")
    if len(set(value)) < 8 or value.lower().startswith(("changeme", "replace", "example")):
        raise ConfigurationError(f"Invalid {name} value")
    return value


def load_settings(environ: Mapping[str, str] | None = None) -> Settings:
    env = os.environ if environ is None else environ
    if any(key.upper().startswith("SENTINEL_") and key not in _ALLOWED
           and key != _DIRECTORY for key in env):
        raise ConfigurationError("Unknown SENTINEL_ setting")
    for key, allowed in _ALLOWED.items():
        if env.get(key) not in allowed:
            raise ConfigurationError(f"Missing or invalid {key}")

    directory = Path(env.get(_DIRECTORY, ""))
    if not directory.is_absolute() or directory.drive.startswith("\\\\"):
        raise ConfigurationError("Expected an absolute local SENTINEL_SECRET_DIR")
    password = _read_secret(directory, "db_password")
    client = _read_secret(directory, "oidc_client_secret")
    if password == client:
        raise ConfigurationError("Database and OIDC credentials must differ")
    return Settings(env["SENTINEL_ENV"], env["SENTINEL_ORIGIN"], env["SENTINEL_ISSUER"],
                    env["SENTINEL_AUDIENCE"], env["SENTINEL_DB_HOST"], password, client)
