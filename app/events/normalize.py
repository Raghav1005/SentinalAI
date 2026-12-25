"""Strict source-bound synthetic exports. No raw text reaches a model or database."""
import csv
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import hmac
from io import StringIO
from ipaddress import ip_address
import json
import re
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.guardrails.pipeline import normalized_text
from app.policy import Grant

LIMIT = 1024 * 1024
MAPPINGS = {
    "linux": {"failed_password": "failure", "accepted_password": "success",
              "sudo_grant": "privilege"},
    "windows": {"4625": "failure", "4624": "success", "4728": "privilege",
                "4732": "privilege", "4719": "control"},
    "firewall": {"deny": "denial", "allow": "allowed", "policy_changed": "control"},
    "application": {"login_failed": "failure", "login_success": "success",
                    "access_denied": "denial", "role_granted": "privilege"},
    "cloud": {"ConsoleLoginFailed": "failure", "ConsoleLogin": "success",
              "AttachRolePolicy": "privilege", "UpdateTrail": "control"},
    "siem": {"authentication_failure": "failure", "authentication_success": "success",
             "access_denied": "denial", "alert": "signal"},
}


@dataclass(frozen=True)
class Source:
    grant: Grant
    source_id: UUID
    adapter: str
    sensor: UUID
    audit_trusted: bool = False


class Metadata(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    change_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_-]{1,64}$")
    reset_confirmed: bool = False


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    event_id: str | None = Field(default=None, pattern=r"^[a-zA-Z0-9_.:-]{1,128}$")
    timestamp: str = Field(pattern=r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,6})?(Z|[+-]([01]\d|2[0-3]):[0-5]\d)$")
    event_type: str = Field(min_length=1, max_length=64)
    source_ip: str | None = None
    destination_ip: str | None = None
    hostname: str | None = Field(default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
    username: str | None = Field(default=None, min_length=1, max_length=256)
    severity: str = Field(default="info", pattern="^(info|low|medium|high|critical)$")
    message: str | None = Field(default=None, max_length=4096)
    metadata: Metadata = Field(default_factory=Metadata)

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def address(cls, value):
        if value is None:
            return None
        if "%" in value:
            raise ValueError("Scoped address")
        ip = ip_address(value)
        return str(getattr(ip, "ipv4_mapped", None) or ip)


class Event(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    event_id: UUID
    tenant_id: UUID
    source_id: UUID
    source: str
    sensor: UUID
    timestamp: datetime
    received_at: datetime
    upstream_id: str | None
    fingerprint: str
    event_type: str
    source_ip: str | None
    destination_ip: str | None
    hostname: str | None
    username: str | None
    severity: str
    message: str | None
    metadata: Metadata
    trusted: bool


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate key")
    return result


SSHD = re.compile(
    r"(?P<timestamp>\S{1,40}) (?P<hostname>\S{1,253}) sshd\[[0-9]{1,10}\]: "
    r"(?P<outcome>Failed|Accepted) password for (?:invalid user )?(?P<username>\S{1,256}) "
    r"from (?P<source_ip>\S{1,64}) port [0-9]{1,5} ssh2")


def adapt(row, adapter: str | None) -> Input:
    if adapter == "linux" and isinstance(row, dict) and set(row) == {"line"}:
        line = row["line"]
        match = SSHD.fullmatch(line) if isinstance(line, str) else None
        if not match:
            raise ValueError("Unsupported SSH event")
        fields = match.groupdict()
        return Input(event_type=fields.pop("outcome").lower() + "_password", **fields)
    if adapter == "windows" and isinstance(row, dict) and "EventID" in row:
        names = {"EventID": "event_type", "EventRecordID": "event_id", "TimeCreated": "timestamp",
                 "Computer": "hostname", "TargetUserName": "username", "IpAddress": "source_ip"}
        if set(row) - names.keys():
            raise ValueError("Unexpected Windows fields")
        fields = {names[k]: v for k, v in row.items()}
        for key in ("event_type", "event_id"):
            if type(fields.get(key)) is int:
                fields[key] = str(fields[key])
        return Input.model_validate(fields)
    return Input.model_validate(row)


def parse(raw: bytes, media: str, scan, adapter: str | None = None) -> list[Input]:
    if type(raw) is not bytes or not 0 < len(raw) <= LIMIT:
        raise ValueError("Invalid size")
    if not callable(scan) or scan(raw) is not True:
        raise PermissionError("Scan denied")
    text = raw.decode("utf-8-sig")
    if "\x00" in text:
        raise ValueError("Binary input")
    if media == "application/json":
        try:
            rows = json.loads(text, object_pairs_hook=unique)
        except RecursionError:
            raise ValueError("Excessive nesting") from None
    elif media == "text/csv":
        reader = csv.reader(StringIO(text, newline=""), strict=True)
        names = next(reader, [])
        if (len(names) != len(set(names)) or not {"timestamp", "event_type"} <= set(names)
                or set(names) - (set(Input.model_fields) - {"metadata"})):
            raise ValueError("Unexpected CSV columns")
        rows = []
        for row in reader:
            if len(row) != len(names) or len(rows) >= 100:
                raise ValueError("Invalid CSV")
            rows.append({name: value for name, value in zip(names, row, strict=True) if value})
    else:
        raise ValueError("Unsupported media")
    if type(rows) is not list or not 1 <= len(rows) <= 100:
        raise ValueError("Invalid batch")
    return [adapt(row, adapter) for row in rows]


def keyed(key: bytes, *fields) -> str:
    if len(key) < 32:
        raise ValueError("Missing tenant secret")
    data = json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(key, data, sha256).hexdigest()


def normalize(item: Input, source: Source, now: datetime, key: bytes) -> Event:
    tenant = source.grant.tenant
    mapping = MAPPINGS.get(source.adapter, {})
    if item.event_type not in mapping:
        raise ValueError("Unknown event type")
    timestamp = datetime.fromisoformat(item.timestamp).astimezone(UTC)
    if timestamp > now + timedelta(minutes=2) or timestamp < now - timedelta(days=30):
        raise ValueError("Outside intake horizon")

    def token(label, value):
        return keyed(key, str(tenant), label, value) if value else None

    user = normalized_text(item.username).strip().casefold() if item.username else None
    host = item.hostname.lower().rstrip(".") if item.hostname else None
    change = token("change", item.metadata.change_id)
    attrs = dict(event_type=mapping[item.event_type], source_ip=item.source_ip,
                 destination_ip=item.destination_ip, username=token("user", user),
                 hostname=token("host", host), severity=item.severity,
                 metadata=dict(change_id=change,
                               reset_confirmed=source.audit_trusted and item.metadata.reset_confirmed))
    fingerprint = keyed(key, str(tenant), str(source.source_id), timestamp.isoformat(),
                        item.event_type, attrs, item.message)
    return Event(event_id=uuid4(), tenant_id=tenant, source_id=source.source_id,
                 source=source.adapter, sensor=source.sensor, trusted=source.audit_trusted,
                 received_at=now, timestamp=timestamp, fingerprint=fingerprint,
                 upstream_id=token("upstream", item.event_id),
                 message="[WITHHELD]" if item.message else None, **attrs)
