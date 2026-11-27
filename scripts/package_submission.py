"""Build a source-only handoff from explicit project paths and scan it for common secrets."""

import hashlib
import json
import re
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FOLDERS = (
    "backend/app",
    "backend/tests",
    "frontend/src",
    "frontend/tests",
    "knowledge",
    "sample_emails",
    "evaluation",
    "docs",
    "scripts",
)
ROOT_FILES = (
    "README.md",
    ".gitignore",
    ".env.example",
    "main.py",
    "azure.yaml",
    "requirements.txt",
    "backend/requirements.txt",
    "backend/requirements-agent.txt",
    "frontend/package.json",
    "frontend/package-lock.json",
    "frontend/vite.config.ts",
    "frontend/tsconfig.json",
    "frontend/tailwind.config.cjs",
    "frontend/postcss.config.cjs",
    "frontend/index.html",
)
PATTERNS = (
    rb"sk-(?:proj-)?[a-zA-Z0-9_-]{24,}",
    rb"-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----",
    rb"AKIA[A-Z0-9]{16}",
)


def main():
    files = {ROOT / f for f in ROOT_FILES}
    for folder in FOLDERS:
        files.update(
            p
            for p in (ROOT / folder).rglob("*")
            if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc"
        )
    for path in files:
        if path.name == ".env" or path.suffix in (".db", ".pem", ".key"):
            raise SystemExit("Unexpected sensitive file in submission")
        content = path.read_bytes()
        if any(re.search(pattern, content) for pattern in PATTERNS):
            raise SystemExit(
                "Review possible credential in " + str(path.relative_to(ROOT))
            )
    target = ROOT / "MailGuard-Submission.zip"
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for f in sorted(files):
            archive.write(f, f.relative_to(ROOT))
    with zipfile.ZipFile(target) as archive:
        if archive.testzip() is not None:
            raise SystemExit("ZIP integrity check failed")
    print(
        json.dumps(
            {
                "files": len(files),
                "bytes": target.stat().st_size,
                "sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
                "secret_pattern_scan": "No matches in included files",
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
