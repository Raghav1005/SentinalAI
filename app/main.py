"""Configuration preflight. This entry point does not open a listener."""

import sys

from app.core.config import ConfigurationError, load_settings


def main() -> int:
    try:
        load_settings()
    except ConfigurationError as error:
        print(f"Startup refused. {error}", file=sys.stderr)
        return 2
    print("SentinelAI development configuration validated.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
