# Software Bill of Materials

`requirements.spdx.json` is an SPDX 2.3 inventory of the exact runtime distributions in `requirements.txt`. It identifies package names, versions, and PyPI package URLs. The lock file records SHA-256 hashes for accepted distribution artifacts.

Regenerate after any runtime lock change:

```bash
python scripts/generate_sbom.py
python scripts/generate_sbom.py --check
```

The GitHub Actions workflow runs the check to ensure the inventory has not drifted from the runtime lock. This is a Python dependency inventory; it does not enumerate OS packages, the Python interpreter, GitHub Action internals, or files in a built container. Development-only dependencies are separately listed in `requirements-dev.txt` and are not included in this runtime inventory.
