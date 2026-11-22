"""Create a small SPDX 2.3 dependency inventory from the hash-locked runtime file."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "requirements.txt"
OUTPUT = ROOT / "docs" / "sbom" / "requirements.spdx.json"
PIN = re.compile(r"^([A-Za-z0-9_.-]+)==([^\s\\]+)")

def main():
    lock_bytes = LOCK.read_bytes()
    lock_text = lock_bytes.decode("utf-8")
    packages = []
    seen = set()
    for line in lock_text.splitlines():
        match = PIN.match(line.strip())
        if not match:
            continue
        name, version = match.groups()
        canonical = re.sub(r"[-_.]+", "-", name).lower()
        if canonical in seen:
            continue
        seen.add(canonical)
        packages.append({
            "name": name,
            "SPDXID": "SPDXRef-Package-" + re.sub(r"[^A-Za-z0-9.-]", "-", canonical),
            "versionInfo": version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": f"pkg:pypi/{canonical}@{version}",
            }],
        })
    if not packages:
        raise SystemExit("No exact package pins found; generate the runtime lock first.")
    now = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    document = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "SecureShop runtime dependency inventory",
        "documentNamespace": "https://spdx.org/spdxdocs/secureshop-runtime-" + hashlib.sha256(lock_bytes).hexdigest(),
        "creationInfo": {
            "created": now,
            "creators": ["Tool: SecureShop-M4-SBOM-generator-1.0"],
            "comment": "Inventory derived from requirements.txt; package hashes are recorded in that lock file. This is not a source-file or container image SBOM.",
        },
        "packages": packages,
        "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": p["SPDXID"]} for p in packages],
    }
    if "--check" in sys.argv:
        if not OUTPUT.exists():
            raise SystemExit(f"SBOM missing: {OUTPUT.relative_to(ROOT)}")
        existing = json.loads(OUTPUT.read_text(encoding="utf-8"))
        if existing.get("packages") != document["packages"]:
            raise SystemExit("SBOM package inventory differs from requirements.txt; regenerate it.")
        print(f"SBOM check passed ({len(packages)} package entries).")
        return
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {OUTPUT.relative_to(ROOT)} with {len(packages)} package entries.")

if __name__ == "__main__":
    main()
