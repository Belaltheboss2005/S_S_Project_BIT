"""Conservative repository scan for likely committed credentials.

This is a guardrail, not a substitute for history scanning or a dedicated scanner.
Known test fixtures and the deliberately vulnerable naive demo are excluded.
"""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {".git", ".venv", ".venv-m4", "venv", "instance", "evidence", "naive", "tests", "__pycache__"}
SKIP_FILES = {"secret_scan.py", ".env.example", "README.md", "Setup_and_summary.md"}
RULES = [
    ("private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{30,}|github_pat_[A-Za-z0-9_]{50,})\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b")),
    ("credential assignment", re.compile(r"(?i)\b(?:password|passwd|secret_key|client_secret|api_key)\b\s*[:=]\s*['\"]([^'\"]{8,})['\"]")),
    ("environment credential", re.compile(r"(?i)^\s*(?:SECRET_KEY|SMTP_PASSWORD|GOOGLE_CLIENT_SECRET|API_KEY)\s*=\s*([^\s#]{8,})")),
]
PLACEHOLDER_PREFIXES = ("your-", "your_", "example-", "example_", "placeholder", "changeme", "dummy-", "dummy_", "<")

def main():
    findings = []
    for path in ROOT.rglob("*"):
        if not path.is_file() or any(part in SKIP_DIRS for part in path.relative_to(ROOT).parts):
            continue
        if path.name in SKIP_FILES or path.suffix.lower() in {".png", ".jpg", ".jpeg", ".pdf", ".db", ".pyc", ".lock"}:
            continue
        try:
            content = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for number, line in enumerate(content.splitlines(), 1):
            for label, pattern in RULES:
                if label == "environment credential" and not path.name.startswith(".env"):
                    continue
                for match in pattern.finditer(line):
                    value = match.group(1) if match.lastindex else match.group(0)
                    if value.lower() in {"password", "secret", "example", "test", "dummy"} or value.lower().startswith(PLACEHOLDER_PREFIXES):
                        continue
                    findings.append(f"{path.relative_to(ROOT)}:{number}: possible {label}")
    if findings:
        print("Potential credentials found; review before committing:", *findings, sep="\n- ")
        return 1
    print("Secret scan passed (repository files checked; known fixtures excluded).")
    return 0

if __name__ == "__main__":
    sys.exit(main())
