"""Watchlist and state files."""

import fcntl
import json
import os
import time
from contextlib import contextmanager
from pathlib import Path
from typing import NamedTuple

import yaml

from cve_agent.pipeline import Image, empty_state

ROOT = Path(__file__).parents[2]  # the project folder
WATCHLIST, STATE, LOCK = ROOT / "watchlist.yaml", ROOT / "state.json", ROOT / "state.lock"


class ConfigError(Exception):
    pass


class Watchlist(NamedTuple):
    platform: str
    hide: frozenset[str]  # package names whose findings are left out
    images: list[Image]


@contextmanager
def lock(path: Path, wait: float = 1800):
    """Held while the watchlist or the state changes, so the daily run and the bot take turns."""
    with open(path, "w") as f:
        deadline = time.monotonic() + wait
        while True:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise ConfigError("another run is still in progress") from None
                time.sleep(1)
        yield


def load_watchlist(path: Path) -> Watchlist:
    try:
        return _parse_watchlist(path.read_text())
    except OSError as exc:
        raise ConfigError(f"cannot read {path.name}: {exc!r}") from exc


def _parse_watchlist(text: str) -> Watchlist:
    """An empty or broken list is an error: accepting it would delete the whole state."""
    try:
        data = yaml.safe_load(text)
        platform, hide = data["platform"], data.get("hide_packages") or []
        images = [Image(i["name"], i.get("service") or "", i.get("owner") or "") for i in data["images"]]
    except (yaml.YAMLError, KeyError, TypeError, AttributeError) as exc:
        raise ConfigError(f"cannot read the watchlist: {exc!r}") from exc
    if not isinstance(hide, list) or not all(isinstance(p, str) for p in hide):
        raise ConfigError("hide_packages must be a list of package names")
    names = [i.name for i in images]
    if not names or not all(isinstance(n, str) and n for n in names):
        raise ConfigError("the watchlist must list at least one image, each with a name")
    if len(set(names)) != len(names):
        raise ConfigError("the watchlist has the same image twice")
    return Watchlist(platform, frozenset(hide), images)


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


def add_image(path: Path, image: Image) -> None:
    """Append to the file as text, so the owner's comments and layout survive."""
    text = path.read_text()
    entry = f"  - name: {json.dumps(image.name)}\n"
    if image.service:
        entry += f"    service: {json.dumps(image.service, ensure_ascii=False)}\n"
    _replace_watchlist(path, text, text.rstrip("\n") + "\n" + entry, lambda old: [*old, image])


def remove_image(path: Path, name: str) -> None:
    text = path.read_text()
    root = yaml.compose(text, Loader=yaml.SafeLoader)
    items = next(value for key, value in root.value if key.value == "images").value
    item = next(i for i in items if any(k.value == "name" and v.value == name for k, v in i.value))
    lines = text.splitlines(keepends=True)
    del lines[item.start_mark.line : item.value[-1][1].end_mark.line + 1]
    _replace_watchlist(path, text, "".join(lines), lambda old: [i for i in old if i.name != name])


def _replace_watchlist(path: Path, old: str, new: str, change) -> None:
    """Write only if the edited text means exactly the intended change."""
    before = _parse_watchlist(old)
    if _parse_watchlist(new) != before._replace(images=change(before.images)):
        raise ConfigError(f"{path.name} has a layout this program cannot edit; change it by hand")
    _write(path, new)


def save_state(path: Path, state: dict) -> None:
    _write(path, json.dumps(state, indent=2, ensure_ascii=False, sort_keys=True) + "\n")


def _write(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
