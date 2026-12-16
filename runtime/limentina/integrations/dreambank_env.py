"""
Load permitted demonstration settings from the project-root .env file.

Called by demonstration and capture workflows that need local credentials
or LangSmith settings. Callers can also supply a different dotenv path.

Reads only the settings named in DEMO_SETTINGS, including gateway tokens
and hashes, the Fineract password, and OpenAI/LangSmith configuration.
Other entries in the dotenv file are ignored.

Adds nonempty values to the process environment without replacing values
already present there. Existing shell settings therefore take priority
over the .env file. A missing dotenv file is left for callers to handle
through their own configuration checks or prompts.

Reads the file as UTF-8 with optional BOM support and disables variable
interpolation so credential values are read literally.

This module loads settings only. It does not generate credentials, verify
that they are valid, connect to services, or print their values.
"""
from limentina.paths import ROOT
import os
from pathlib import Path

DEMO_SETTINGS = tuple(
    f"DREAMBANK_GATEWAY_{kind}_{suffix}"
    for suffix in ("001", "002", "004") for kind in ("HASH", "TOKEN")
) + ("OPENAI_API_KEY", "LANGSMITH_API_KEY", "DREAMBANK_GATEWAY_HASH_003",
                 "DREAMBANK_GATEWAY_TOKEN_003", "DREAMBANK_FINERACT_PASSWORD",
                 "LANGSMITH_ENDPOINT", "LANGSMITH_AGENT_ID", "LANGSMITH_AGENT_ENVIRONMENT")


def load_demo_env(path=None):
    path = Path(path) if path is not None else ROOT / '.env'
    if not path.is_file():
        return

    from dotenv import dotenv_values

    values = dotenv_values(path, encoding="utf-8-sig", interpolate=False)
    for name in DEMO_SETTINGS:
        if values.get(name):
            os.environ.setdefault(name, values[name])
