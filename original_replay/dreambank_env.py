"""Load demo settings from the .env beside this module."""
import os
from pathlib import Path

DEMO_SETTINGS = tuple(
    f"DREAMBANK_GATEWAY_{kind}_{suffix}"
    for suffix in ("001", "002", "004") for kind in ("HASH", "TOKEN")
) + ("OPENAI_API_KEY", "LANGSMITH_API_KEY", "DREAMBANK_GATEWAY_HASH_003",
                 "DREAMBANK_GATEWAY_TOKEN_003", "DREAMBANK_FINERACT_PASSWORD",
                 "LANGSMITH_ENDPOINT", "LANGSMITH_AGENT_ID", "LANGSMITH_AGENT_ENVIRONMENT")


def load_demo_env(path=None):
    path = Path(path) if path is not None else Path(__file__).with_name(".env")
    if not path.is_file():
        return

    from dotenv import dotenv_values

    values = dotenv_values(path, encoding="utf-8-sig", interpolate=False)
    for name in DEMO_SETTINGS:
        if values.get(name):
            os.environ.setdefault(name, values[name])
