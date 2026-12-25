"""Watchlist and state files."""

import json
import os
from pathlib import Path

import yaml

from pipeline import Image, empty_state


class ConfigError(Exception):
    pass


def load_watchlist(path: Path) -> tuple[str, list[Image]]:
    """An empty or broken list is an error: accepting it would delete the whole state."""
    try:
        data = yaml.safe_load(path.read_text())
        platform = data["platform"]
        images = [Image(i["name"], i.get("service") or "", i.get("owner") or "") for i in data["images"]]
    except (OSError, yaml.YAMLError, KeyError, TypeError, AttributeError) as exc:
        raise ConfigError(f"cannot read {path.name}: {exc!r}") from exc
    names = [i.name for i in images]
    if not names or not all(isinstance(n, str) and n for n in names):
        raise ConfigError(f"{path.name} must list at least one image, each with a name")
    if len(set(names)) != len(names):
        raise ConfigError(f"{path.name} lists the same image twice")
    return platform, images


def load_state(path: Path) -> dict:
    """A missing file is a first run. A damaged file is an error, never an empty state."""
    if not path.exists():
        return empty_state()
    try:
        state = json.loads(path.read_text())
        if state["schema_version"] != 1 or not isinstance(state["images"], dict):
            raise ValueError("unsupported schema")
    except (ValueError, KeyError, TypeError) as exc:
        raise ConfigError(f"{path.name} is damaged: {exc!r}") from exc
    return state


def save_state(path: Path, state: dict) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w") as f:
        json.dump(state, f, indent=2, ensure_ascii=False, sort_keys=True)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
