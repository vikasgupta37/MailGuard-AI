from importlib.metadata import version
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from backend.app.config import MODE, MODEL
import os

print("Python", sys.version.split()[0])
for name in (
    "agent-framework-core",
    "agent-framework-openai",
    "agent-framework-foundry-hosting",
    "fastapi",
    "pydantic",
):
    print(name, version(name))
print(
    "Mode",
    MODE,
    "configured model",
    MODEL,
    "key configured",
    bool(os.getenv("OPENAI_API_KEY")),
)
