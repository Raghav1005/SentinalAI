"""Read-only compatibility test for approved public JSON, never a publication path."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

import httpx

from app.guardrails.pipeline import Pipeline, SECRET
from app.ingestion.advisories import KEV, NVD, stage_advisories
from app.ingestion.attack import ApprovedSnapshot, MAX_BYTES, SOURCE, Quarantined, stage
from app.ingestion.windows_scan import scan_public_json
from app.policy import Grant
from scripts.verify_pii import load_pii
from scripts.verify_safety import CANDIDATES, load_candidate

SOURCES = {"attack": SOURCE, "nvd": NVD, "kev": KEV}


def cached_detectors(root: Path):
    def offline(_):
        raise FileNotFoundError("Missing local artifact")

    cache = Path(__file__).resolve().parents[1] / ".models"
    for name in ("pii", "injection", "toxicity"):
        (root/name).mkdir()
    with httpx.Client(transport=httpx.MockTransport(offline), trust_env=False) as client:
        pii = load_pii(root/"pii", client, cache=cache)
        models = {name: load_candidate(client, root/name, spec, cache=cache)
                  for name, spec in CANDIDATES.items()}
    return pii, models


def cached_pipeline(root: Path) -> Pipeline:
    pii, models = cached_detectors(root)
    detect = models["injection"].detect
    return Pipeline(anonymize=pii.redact, secrets=lambda text: bool(SECRET.search(text)),
                    injection=detect, jailbreak=detect, toxicity=models["toxicity"].detect)


def verify(raw, source, revision, digest, pipeline):
    grant = Grant(uuid4(), uuid4(), "I", 1, True)
    events = []
    snapshot = ApprovedSnapshot(grant.tenant, grant.actor, SOURCES[source], digest, revision)
    adapter = stage if source == "attack" else stage_advisories
    batch = adapter(raw, snapshot=snapshot, session=grant, resolve=lambda: grant,
                    scan=scan_public_json, pipeline=pipeline, audit=events.append)
    if events != ["pending_review"] or batch.state != "pending_review":
        raise RuntimeError("Unexpected review state")
    return len(batch.records), len(batch.withdrawn)


def fixture():
    data = dict(catalogVersion="2020.01.02", dateReleased="2020-01-02T00:00:00Z", count=1,
                vulnerabilities=[dict(cveID="CVE-2020-0000", vendorProject="Example",
                                      product="Sample application", vulnerabilityName="Sample issue",
                                      dateAdded="2020-01-01", dueDate="2020-01-10",
                                      shortDescription="The application needs an update.",
                                      requiredAction="Apply the approved update.")])
    return json.dumps(data).encode()


def smoke(pipeline):
    timestamp = "2020-01-02T00:00:00"
    item = dict(id="CVE-2020-0000", published=timestamp, lastModified=timestamp,
                vulnStatus="Analyzed", descriptions=[dict(lang="en", value="Sample application issue.")])
    page = dict(format="NVD_CVE", version="2.0", timestamp=timestamp, totalResults=1,
                resultsPerPage=1, startIndex=0, vulnerabilities=[dict(cve=item)])
    failed = False
    for source, raw in (("nvd", json.dumps(page).encode()), ("kev", fixture())):
        try:
            counts = verify(raw, source, "a"*40, sha256(raw).hexdigest(), pipeline)
            if counts != (1, 0):
                raise RuntimeError("Unexpected counts")
            print("PASS synthetic", source, "pending 1, no persistence")
        except Quarantined:
            failed = True
            print("REVIEW synthetic", source, "scanner, validation or guardrail denial")
    return int(failed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", choices=SOURCES)
    parser.add_argument("--file", type=Path)
    parser.add_argument("--revision")
    parser.add_argument("--sha256")
    args = parser.parse_args()
    values = vars(args).values()
    synthetic = all(v is None for v in values)
    if not synthetic and not all(values):
        parser.error("Supply source, file, revision and independently approved SHA-256 together")
    try:
        if not synthetic:
            source, revision, digest = args.source, args.revision, args.sha256
            path = args.file
            if (path.anchor.startswith("\\\\") or path.suffix.lower() != ".json"
                    or path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= MAX_BYTES):
                raise ValueError("Invalid input")
            with path.open("rb") as stream:
                raw = stream.read(MAX_BYTES + 1)
            if sha256(raw).hexdigest() != digest:
                raise ValueError("Digest mismatch")
        with TemporaryDirectory() as folder:
            pipeline = cached_pipeline(Path(folder))
            if synthetic:
                return smoke(pipeline)
            counts = verify(raw, source, revision, digest, pipeline)
        print("PASS public file", source,
              "pending", counts[0], "withdrawn", counts[1], "no persistence")
        return 0
    except Quarantined:
        print("REVIEW scanner, validation or guardrail denial")
    except Exception as error:
        print("INCOMPLETE input or detector setup", type(error).__name__)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
