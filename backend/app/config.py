import json
import os
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[2]
load_dotenv(ROOT / ".env")
MAX_BYTES = int(os.getenv("MAILGUARD_MAX_BYTES", "262144"))
MODE = os.getenv("MAILGUARD_MODE", "offline")
MODEL = os.getenv("OPENAI_MODEL", "gpt-4.1-mini")


def data(path: str):
    try:
        return json.loads((ROOT / path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RuntimeError("Local knowledge or fixture unavailable") from exc
