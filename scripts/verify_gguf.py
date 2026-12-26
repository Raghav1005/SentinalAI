"""Verify a staged GGUF against a pinned publisher record before import."""
import argparse
import json
from pathlib import Path
import sys

from scripts.verify_local_model import SOURCES, checked_file, regular


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    parser.add_argument("--source", required=True, choices=SOURCES)
    args = parser.parse_args(argv)
    source = SOURCES[args.source]
    try:
        path = regular(args.file.parent, args.file.name)
        checked_file(path, source.size, source.sha256, weights=True)
    except (ValueError, OSError):
        print("REVIEW staged model verification failed", file=sys.stderr)
        return 1
    print(json.dumps(dict(repository=source.repository, revision=source.revision,
                          filename=source.filename, model_bytes=source.size,
                          model_sha256=source.sha256, source_match=True,
                          review=source.review, generation=False), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
