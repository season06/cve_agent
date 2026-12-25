"""Exhaustive model checking of the real pipeline code.

The checker runs pipeline.run() itself, not a copy of its logic. For every state file the program can
reach, every situation in the outside world, and every combination of failures, it runs the program and
checks the rules in check_run(). See docs/verification.md for the rules and the limits.
"""

import json
import re
import sys
import types
from collections.abc import Iterator
from contextlib import nullcontext
from dataclasses import dataclass
from itertools import product
from pathlib import Path

ROOT = Path(__file__).parent.parent
MODULES = ("core", "messages", "pipeline", "commands")


class Crash(BaseException):
    """The process dies here. BaseException, so no handler in the program can swallow it."""


class Violation(Exception):
    pass


# ---------------------------------------------------------------- program under test


def load_program(edits: tuple[tuple[str, str, str], ...] = ()) -> types.SimpleNamespace:
    """Load the real modules from source, optionally with (module, old, new) edits to plant a bug."""
    saved = {name: sys.modules.pop(name, None) for name in MODULES}
    try:
        for name in MODULES:
            source = (ROOT / f"{name}.py").read_text()
            for module, old, new in edits:
                if module == name:
                    if source.count(old) != 1:
                        raise ValueError(f"edit no longer matches {name}.py: {old!r}")
                    source = source.replace(old, new)
            module = types.ModuleType(name)
            sys.modules[name] = module
            exec(compile(source, f"{name}.py", "exec"), module.__dict__)
        return types.SimpleNamespace(**{name: sys.modules[name] for name in MODULES})
    finally:
        for name, module in saved.items():
            sys.modules.pop(name, None)
            if module is not None:
                sys.modules[name] = module


# ---------------------------------------------------------------- the outside world


@dataclass(frozen=True)
class Cve:
    """packages maps (name, path) to whether a fix is released."""

    packages: tuple[tuple[tuple[str, str], bool], ...]
    tag: bool = False
    kev: bool = False


World = dict[str, dict[str, Cve]]  # watched image -> CVE id -> Cve

SSL = ("libssl3", "")
STD = ("stdlib", "usr/local/bin/gosu")


def cve_options(packages, tags=(False,), kevs=(False,)) -> list[Cve | None]:
    """Every condition one CVE can be in, including not present (None)."""
    out: list[Cve | None] = [None]
    for status in product((None, False, True), repeat=len(packages)):
        present = tuple((p, s) for p, s in zip(packages, status, strict=True) if s is not None)
        if present:
            out += [Cve(present, tag, kev) for tag in tags for kev in kevs]
    return out


BOTH = (False, True)


def worlds_packages() -> list[World]:
    """One CVE in two packages, with every mix of fix, upgrade tag and KEV."""
    return [{"app:1": {"CVE-2026-0001": c} if c else {}} for c in cve_options([SSL, STD], BOTH, BOTH)]


def worlds_messages() -> list[World]:
    """Two CVEs that never fit in one message, so delivery can fail halfway."""
    first = cve_options([SSL, STD], tags=BOTH)
    second = cve_options([SSL], kevs=BOTH)
    return [
        {"app:1": {i: c for i, c in (("CVE-2026-0001", a), ("CVE-2026-0002", b)) if c}}
        for a, b in product(first, second)
    ]


def worlds_images() -> list[World]:
    """Two images that are added to and removed from the watchlist independently."""
    options = ["unlisted", *cve_options([SSL])]
    out = []
    for pair in product(options, repeat=2):
        world = {
            name: {"CVE-2026-0001": c} if c else {}
            for name, c in zip(("app:1", "app:2"), pair, strict=True)
            if c != "unlisted"
        }
        if world:  # store.load_watchlist rejects an empty list
            out.append(world)
    return out


def worlds_commands() -> list[World]:
    """What the registry holds. Which of these images are watched is part of the state here."""
    return [
        {name: {"CVE-2026-0001": c} if c else {} for name, c in zip(("app:1", "app:2"), pair, strict=True)}
        for pair in product((None, Cve(((SSL, True),))), repeat=2)
    ]


SCENARIOS = {
    "packages": (worlds_packages, 4096),
    "messages": (worlds_messages, 1),
    "images": (worlds_images, 4096),
    "commands": (worlds_commands, 4096),
}


# ---------------------------------------------------------------- facts: the vocabulary of the rules


def world_facts(world: World) -> set[tuple]:
    facts = set()
    for image, cves in world.items():
        for cve_id, cve in cves.items():
            for (name, path), fixed in cve.packages:
                facts.add((image, cve_id, "package", name, path))
                if fixed:
                    facts.add((image, cve_id, "fixed", name, path))
            if cve.tag:
                facts.add((image, cve_id, "tag"))
            if cve.kev:
                facts.add((image, cve_id, "kev"))
    return facts


def stored_facts(state: dict) -> set[tuple]:
    facts = set()
    for image, record in state["images"].items():
        for key, finding in record["findings"].items():
            cve_id, name, path = key.split("|")
            facts.add((image, cve_id, "package", name, path))
            if finding["fixed_version"]:
                facts.add((image, cve_id, "fixed", name, path))
            if finding["recommended_tag"]:
                facts.add((image, cve_id, "tag"))
            if finding["in_kev"]:
                facts.add((image, cve_id, "kev"))
    return facts


HEADER = re.compile(r"^(📋|🚨) <b>\[[^\]]+\] ([^<]+)</b>")
PACKAGES = re.compile(r"套件</b>: (.+): <code>[^<]*</code> (?:→ <code>([^<]+)</code>|（尚無修補版）)")
PACKAGE = re.compile(r"<code>([^<]+)</code>(?: \(([^)]*)\))?")


def parse_message(text: str) -> tuple[str, str, list[set[tuple]]]:
    """Read a message the way its recipient would: kind, image, and the facts told per CVE."""
    if text.startswith("⚠️"):
        return "failure", "", []
    header = HEADER.match(text)
    if not header:
        return "reply", "", []
    kind, image = header.groups()
    blocks = []
    for block in text.split("\n\n")[1:]:
        cve_id = re.search(r"CVE-\d+-\d+", block)[0]
        facts = set()
        for names, fixed in PACKAGES.findall(block):
            for name, path in PACKAGE.findall(names):
                facts.add((image, cve_id, "package", name, path))
                if fixed:
                    facts.add((image, cve_id, "fixed", name, path))
        if "建議升級 Image" in block:
            facts.add((image, cve_id, "tag"))
        if "CISA KEV: 是" in block:
            facts.add((image, cve_id, "kev"))
        blocks.append(facts)
    return ("baseline" if kind == "📋" else "alert"), image, blocks


# ---------------------------------------------------------------- one run, with chosen failures


class Choices:
    """Replays a list of choices, then takes option 0 (everything works) and notes the alternatives."""

    def __init__(self, prefix: tuple[int, ...]):
        self.prefix = prefix
        self.taken: list[int] = []
        self.options: list[int] = []

    def pick(self, options: int) -> int:
        i = len(self.taken)
        choice = self.prefix[i] if i < len(self.prefix) else 0
        self.taken.append(choice)
        self.options.append(options)
        return choice


@dataclass
class Run:
    before: dict
    after: dict
    delivered: list[tuple[str, str, list[set[tuple]]]]
    scan_failed: set[str]
    kev_failed: bool
    send_failed: bool
    crashed: bool


def make_effects(program, world: World, run: Run, choices: Choices, write):
    """Stand-ins for the outside world that fail on request. write(state) replaces the state file."""
    core, pipeline = program.core, program.pipeline
    told: set[tuple] = set()
    old = stored_facts(run.before)

    def scan(name):
        if choices.pick(2):
            run.scan_failed.add(name)
            raise pipeline.ScanError("scan failed")
        return core.ScanResult(
            tuple(
                core.Finding(cve_id, pkg, path, "1.0", "1.1" if fixed else None, "app:9" if cve.tag else None)
                for cve_id, cve in world[name].items()
                for (pkg, path), fixed in cve.packages
            )
        )

    def fetch_kev():
        if choices.pick(2):
            run.kev_failed = True
            return None
        return frozenset(cve_id for cves in world.values() for cve_id, cve in cves.items() if cve.kev)

    def send(text):
        # 0 accepted, 1 rejected, 2 accepted but the reply is lost, 3 crash before, 4 crash after
        choice = choices.pick(5)
        if choice == 3:
            raise Crash
        if choice != 1:
            message = parse_message(text)
            run.delivered.append(message)
            told.update(*message[2])
        if choice == 4:
            raise Crash
        if choice in (1, 2):
            run.send_failed = True
            raise pipeline.SendError("send failed")

    def save(state):
        choice = choices.pick(3)  # 0 saved, 1 crash before, 2 crash after
        if choice == 1:
            raise Crash
        # Rule 1, checked at every single write: nothing is recorded as told unless it was delivered.
        untold = stored_facts(state) - old - told
        if untold:
            raise Violation(f"R1 stored but never delivered: {sorted(untold)}")
        write(json.dumps(state, sort_keys=True))
        if choice == 2:
            raise Crash

    return pipeline.Effects(scan, fetch_kev, send, save, lambda: "T")


def execute(program, world: World, before: str, max_len: int, choices: Choices) -> Run:
    pipeline = program.pipeline
    disk = [before]
    run = Run(json.loads(before), {}, [], set(), False, False, False)
    effects = make_effects(program, world, run, choices, lambda text: disk.__setitem__(0, text))
    images = [pipeline.Image(name) for name in world]
    try:
        pipeline.run(images, json.loads(before), effects, max_len)
    except Crash:
        run.crashed = True
    run.after = json.loads(disk[0])
    return run


def check_run(world: World, run: Run) -> None:
    truth, old, new = world_facts(world), stored_facts(run.before), stored_facts(run.after)
    before, after = run.before["images"], run.after["images"]

    def require(ok: bool, message: str) -> None:
        if not ok:
            raise Violation(message)

    for kind, image, blocks in run.delivered:
        if kind == "failure":
            require(bool(run.scan_failed), "R4 failure notice without a failure")
            continue
        require(image in world and image not in run.scan_failed, f"R3 message about unscanned image {image}")
        require((kind == "baseline") == (image not in before), "R4 baseline sent for a known image, or missing")
        for facts in blocks:
            carried = {f for f in old if f[2] == "tag" or (f[2] == "kev" and run.kev_failed)}
            require(facts <= truth | carried, f"R2 false statement: {sorted(facts - truth - carried)}")
            require(bool(facts - old), f"R4 repeated message: {sorted(facts)}")

    for image in run.scan_failed:
        require(before.get(image) == after.get(image), f"R3 failed scan changed the record of {image}")

    if run.crashed:
        return
    require(set(after) <= set(world), "R6 record kept for an image that left the watchlist")
    if run.scan_failed and not run.send_failed:
        require(any(kind == "failure" for kind, _, _ in run.delivered), "R5 scan failure not reported")
    if run.send_failed:
        return
    for image in set(world) - run.scan_failed:
        want = {f for f in truth if f[0] == image}
        have = {f for f in new if f[0] == image}
        was = {f for f in old if f[0] == image}
        require(image in after, f"R5 no record of {image} after a successful run")
        if run.kev_failed:
            still = {f[:2] for f in want}
            want = {f for f in want if f[2] != "kev"} | {f for f in was if f[2] == "kev" and f[:2] in still}
        require(want <= have, f"R5 missed: {sorted(want - have)}")
        extra = {f for f in have - want if f[2] != "tag"}
        require(not extra, f"R6 outdated record: {sorted(extra)}")


# ---------------------------------------------------------------- exhaustive search


def all_runs(attempt) -> Iterator[tuple[tuple[int, ...], object]]:
    """Every combination of failures. attempt(choices) does one run and checks it."""
    stack: list[tuple[int, ...]] = [()]
    while stack:
        prefix = stack.pop()
        choices = Choices(prefix)
        try:
            result = attempt(choices)
        except Violation as exc:
            result = exc
        yield tuple(choices.taken), result
        for i in range(len(prefix), len(choices.taken)):
            for other in range(1, choices.options[i]):
                stack.append((*choices.taken[:i], other))


def explore_state(program, scenario: str, before: str) -> tuple[int, set[str], str | None]:
    """Try every world and failure from one state file. Returns (runs, next states, first violation)."""
    if scenario == "commands":
        return explore_commands(program, before)
    make_worlds, max_len = SCENARIOS[scenario]
    runs, reached = 0, set()
    for world in make_worlds():

        def attempt(choices, world=world):
            run = execute(program, world, before, max_len, choices)
            check_run(world, run)
            return run

        for choices, result in all_runs(attempt):
            runs += 1
            if isinstance(result, Violation):
                return runs, reached, f"{result}\n  state: {before}\n  world: {world}\n  choices: {choices}"
            reached.add(json.dumps(result.after, sort_keys=True))
    return runs, reached, None


def initial_state(program, scenario: str) -> str:
    state = program.pipeline.empty_state()
    return json.dumps({"watch": ["app:1"], "state": state} if scenario == "commands" else state, sort_keys=True)


# ---------------------------------------------------------------- Telegram commands

OWNER = "1"
ACTIONS = [
    *((OWNER, f"/{verb} {name}") for verb in ("add", "remove") for name in ("app:1", "app:2")),
    (OWNER, "/list"),
    (OWNER, "/add app"),
    (OWNER, "hello"),
    ("2", "/add app:2"),
    ("2", "/remove app:1"),
    ("2", "/list"),
    None,  # the daily run
]


def explore_commands(program, before: str) -> tuple[int, set[str], str | None]:
    """Commands and daily runs in any order. The state is the watchlist file plus the state file."""
    runs, reached = 0, set()
    for world in worlds_commands():
        for action in ACTIONS:

            def attempt(choices, world=world, action=action):
                return run_action(program, world, before, action, choices)

            for choices, result in all_runs(attempt):
                runs += 1
                if isinstance(result, Violation):
                    detail = f"\n  state: {before}\n  world: {world}\n  action: {action}\n  choices: {choices}"
                    return runs, reached, f"{result}{detail}"
                reached.add(result)
    return runs, reached, None


def run_action(program, world: World, before: str, action: tuple[str, str] | None, choices: Choices) -> str:
    disk = json.loads(before)
    watch, state = disk["watch"], json.dumps(disk["state"], sort_keys=True)
    if action is None:
        watched = {name: world[name] for name in watch}
        run = execute(program, watched, state, 4096, choices)
        check_run(watched, run)
        return json.dumps({"watch": watch, "state": run.after}, sort_keys=True)

    files = {"watch": list(watch), "state": state}
    run = Run(json.loads(state), {}, [], set(), False, False, False)

    def write_watchlist(names):
        choice = choices.pick(3)  # 0 written, 1 crash before, 2 crash after
        if choice == 1:
            raise Crash
        files["watch"] = names
        if choice == 2:
            raise Crash

    fx = program.commands.CommandEffects(
        pipeline=make_effects(program, world, run, choices, lambda text: files.__setitem__("state", text)),
        lock=nullcontext,
        images=lambda: [program.pipeline.Image(name) for name in files["watch"]],
        state=lambda: json.loads(files["state"]),
        add=lambda image: write_watchlist([*files["watch"], image.name]),
        remove=lambda name: write_watchlist([n for n in files["watch"] if n != name]),
    )
    try:
        program.commands.handle({"chat": {"id": int(action[0])}, "text": action[1]}, OWNER, fx)
    except Crash:
        run.crashed = True
    run.after = json.loads(files["state"])
    check_command(world, run, action, watch, files["watch"], len(choices.taken))
    return json.dumps({"watch": files["watch"], "state": run.after}, sort_keys=True)


def check_command(world: World, run: Run, action, watch: list[str], after: list[str], effects_used: int) -> None:
    def require(ok: bool, message: str) -> None:
        if not ok:
            raise Violation(f"{message} ({action[1]!r})")

    sender, text = action
    verb, _, name = text.partition(" ")
    target = name if name in world else None
    old, new = run.before["images"], run.after["images"]

    if sender != OWNER:
        require(effects_used == 0 and after == watch and old == new, "C1 reacted to a stranger")
        return
    allowed = {"/add": {target}, "/remove": {target}}.get(verb, set()) - {None}
    require(set(watch) ^ set(after) <= allowed and len(after) == len(set(after)), "C2 changed another image")
    require(len(after) > 0, "C2 emptied the watchlist")
    for image in set(watch) & set(after) - allowed:
        require(old.get(image) == new.get(image), f"C2 changed the record of {image}")
    truth = world_facts(world)
    for kind, image, blocks in run.delivered:
        require(kind == "reply" or (kind == "baseline" and image == target), f"C2 unrelated message: {kind} {image}")
        require(all(facts <= truth for facts in blocks), "R2 false statement")
    if run.scan_failed:
        require(after == watch and old == new, "C3 a failed scan changed something")
    if run.crashed:
        return
    if not run.send_failed:
        require(bool(run.delivered), "C4 no answer to the owner")
    if verb == "/add" and target and target not in watch and not run.scan_failed:
        require(target in after, "C4 image not added")
        if not run.send_failed:
            told = any(kind == "baseline" for kind, _, _ in run.delivered)
            require(told and target in new, "C4 added without a summary")
    if verb == "/remove" and target in watch and len(watch) > 1:
        require(target not in after and target not in new, "C4 image not removed")
