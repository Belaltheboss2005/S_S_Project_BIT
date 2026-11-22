"""Fail if a requirements file contains unpinned package declarations."""
from pathlib import Path
import re
import sys

FILES = ("requirements.txt", "requirements-dev.txt")
PIN = re.compile(r"^[A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_,.-]+\])?==[^;\s]+(?:\s+\\)?$")
HASH = re.compile(r"^--hash=sha256:[0-9a-f]{64}\\?$" )

def main():
    problems = []
    for name in FILES:
        path = Path(name)
        if not path.exists():
            problems.append(f"{name}: missing")
            continue
        current_package = None
        has_hash = False
        for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith("-r "):
                continue
            if line.startswith("--hash="):
                hash_value = line.split()[0]
                if not HASH.fullmatch(hash_value):
                    problems.append(f"{name}:{number}: invalid SHA-256 hash")
                else:
                    has_hash = True
                if not line.endswith("\\") and current_package:
                    if not has_hash:
                        problems.append(f"{name}:{number}: {current_package} has no SHA-256 hash")
                    current_package, has_hash = None, False
                continue
            if current_package and not has_hash:
                problems.append(f"{name}:{number}: {current_package} has no SHA-256 hash")
            if not PIN.fullmatch(line):
                problems.append(f"{name}:{number}: expected exact package==version followed by SHA-256 hash lines")
                current_package = None
            else:
                current_package = line.split("==", 1)[0]
                has_hash = False
                if not line.endswith("\\"):
                    problems.append(f"{name}:{number}: {current_package} is missing hash continuation")
        if current_package and not has_hash:
            problems.append(f"{name}: {current_package} has no SHA-256 hash")
    if problems:
        print("Dependency lock check failed:", *problems, sep="\n- ")
        return 1
    print("Dependency lock check passed.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
