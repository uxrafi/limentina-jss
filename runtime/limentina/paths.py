"""
Define shared filesystem locations for the reorganised Dreambank project.

Imported by modules that need configuration, frozen research fixtures,
local settings or root-level output locations.

ROOT identifies the Dreambank directory containing the limentina package.
CONFIG points to the root config folder. FIXTURES points to the frozen
research fixtures under limentina/experiments/fixtures.

Derives these locations from this file's location rather than the current
working directory. Moving implementation modules into subfolders therefore
does not move their configuration or evidence locations.

The .env file, experiment_runs and research_archives remain at the
Dreambank root. Callers use ROOT when constructing those paths.

This module defines paths only. It does not read credentials, create
directories, load policies, or contact external services.
"""


from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG = ROOT / "config"
FIXTURES = ROOT / "limentina" / "experiments" / "fixtures"
