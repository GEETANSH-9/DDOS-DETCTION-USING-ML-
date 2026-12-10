"""Read experiment configs (TOML)."""

from __future__ import annotations

import sys
from pathlib import Path

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    import tomli as tomllib

from .evaluate import RunSpec


def load_config(path: str | Path) -> dict:
    with open(path, "rb") as f:
        cfg = tomllib.load(f)
    cfg.setdefault("evaluation", {})
    cfg["runs"] = [RunSpec(protocol=r["protocol"], models=list(r["models"]), feature_sets=list(r["feature_sets"]),
                           params=dict(r.get("params", {})), name=r.get("name")) for r in cfg.get("run", [])]
    return cfg
