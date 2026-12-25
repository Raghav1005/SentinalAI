"""Run both independent live checks, one disposable environment at a time."""
import subprocess
import sys


def main() -> int:
    for module in ("scripts.verify_postgres", "scripts.verify_identity"):
        result = subprocess.run([sys.executable, "-m", module], check=False)
        if result.returncode:
            return result.returncode
    print("PASS direct SQL isolation, identity, denial audits and readiness recovery")
    return 0


if __name__ == "__main__":
    sys.exit(main())
