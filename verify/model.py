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
from dataclasses import dataclass, field
from itertools import product
from pathlib import Path

SOURCE = Path(__file__).parent.parent / "src" / "cve_agent"
MODULES = {  # in import order
    "core": "core",
    "messages": "telegram/messages",
    "pipeline": "pipeline",
    "upgrade": "upgrade",
    "commands": "telegram/commands",
}


class Crash(BaseException):
    """The process dies here. BaseException, so no handler in the program can swallow it."""


class Violation(Exception):
    pass


# ---------------------------------------------------------------- program under test


def load_program(edits: tuple[tuple[str, str, str], ...] = ()) -> types.SimpleNamespace:
    """Load the real modules from source, optionally with (module, old, new) edits to plant a bug.

    They go into a fresh, empty package. An edited module can therefore never mix with an unedited one, and
    code under test that starts to import a module with real side effects fails here at once.
    """
    outside = {name: sys.modules.pop(name) for name in list(sys.modules) if name.split(".")[0] == "cve_agent"}
    try:
        for name in ("cve_agent", "cve_agent.telegram"):
            package = sys.modules[name] = types.ModuleType(name)
            package.__path__ = []
        sys.modules["cve_agent"].telegram = sys.modules["cve_agent.telegram"]
        loaded = {}
        for name, path in MODULES.items():
            source = (SOURCE / f"{path}.py").read_text()
            for target, old, new in edits:
                if target == name:
                    if source.count(old) != 1:
                        raise ValueError(f"edit no longer matches {path}.py: {old!r}")
                    source = source.replace(old, new)
            full_name = f"cve_agent.{path.replace('/', '.')}"
            module = loaded[name] = sys.modules[full_name] = types.ModuleType(full_name)
            setattr(sys.modules[full_name.rpartition(".")[0]], name, module)
            exec(compile(source, f"{path}.py", "exec"), module.__dict__)
        return types.SimpleNamespace(**loaded)
    finally:
        for name in [n for n in sys.modules if n.split(".")[0] == "cve_agent"]:
            del sys.modules[name]
        sys.modules.update(outside)


# ---------------------------------------------------------------- the outside world


@dataclass(frozen=True)
class Cve:
    """packages maps (name, path) to whether a fix is released."""

    packages: tuple[tuple[tuple[str, str], bool], ...]
    tag: bool = False
    kev: bool = False


@dataclass(frozen=True)
class ImageWorld:
    cves: tuple[tuple[str, Cve], ...] = ()
    digest: str = "d1"
    lean: bool = False  # a leaner variant exists
    hidden: frozenset[str] = frozenset()


World = dict[str, ImageWorld]  # everything the registry holds for the watched images

SSL = ("libssl3", "")
STD = ("stdlib", "usr/local/bin/gosu")
ONE, TWO = "CVE-2026-0001", "CVE-2026-0002"
BOTH = (False, True)


def cve_options(packages, tags=(False,), kevs=(False,)) -> list[Cve | None]:
    """Every condition one CVE can be in, including not present (None)."""
    out: list[Cve | None] = [None]
    for status in product((None, False, True), repeat=len(packages)):
        present = tuple((p, s) for p, s in zip(packages, status, strict=True) if s is not None)
        if present:
            out += [Cve(present, tag, kev) for tag in tags for kev in kevs]
    return out


def image(one: Cve | None = None, two: Cve | None = None, **kw) -> ImageWorld:
    return ImageWorld(tuple((i, c) for i, c in ((ONE, one), (TWO, two)) if c), **kw)


def worlds_packages() -> list[World]:
    """One CVE in two packages, with every mix of fix, upgrade tag and KEV."""
    return [{"app:1": image(c)} for c in cve_options([SSL, STD], BOTH, BOTH)]


def worlds_messages() -> list[World]:
    """Two CVEs that never fit in one message, so delivery can fail halfway."""
    return [
        {"app:1": image(a, b)} for a, b in product(cve_options([SSL, STD], tags=BOTH), cve_options([SSL], kevs=BOTH))
    ]


def worlds_images() -> list[World]:
    """Two images that are added to and removed from the watchlist independently."""
    options = [None, *(image(c) for c in cve_options([SSL]))]
    pairs = product(options, repeat=2)
    worlds = [{name: w for name, w in zip(("app:1", "app:2"), pair, strict=True) if w} for pair in pairs]
    return [w for w in worlds if w]  # store.load_watchlist rejects an empty list


def worlds_rebuilds() -> list[World]:
    """The tag is rebuilt, CVEs leave or become hidden, and a leaner variant appears."""
    first = [None, "hidden", Cve(((SSL, True),)), Cve(((SSL, True), (STD, False)))]
    second = [None, Cve(((SSL, False),))]
    return [
        {
            "app:1": image(
                None if a == "hidden" else a,
                b,
                digest=digest,
                lean=lean,
                hidden=frozenset({f"{ONE}|{SSL[0]}|"} if a == "hidden" else ()),
            )
        }
        for a, b, digest, lean in product(first, second, ("d1", "d2"), BOTH)
    ]


def worlds_commands() -> list[World]:
    """What the registry holds. Which of these images are watched is part of the state here."""
    options = (None, Cve(((SSL, True),)))
    return [{"app:1": image(a), "app:2": image(b)} for a, b in product(options, repeat=2)]


SCENARIOS: dict = {
    "packages": (worlds_packages, 4096),
    "messages": (worlds_messages, 1),
    "images": (worlds_images, 4096),
    "rebuilds": (worlds_rebuilds, 1),
    "commands": (worlds_commands, 4096),
}


# ---------------------------------------------------------------- facts: the vocabulary of the rules


def world_facts(world: World) -> set[tuple]:
    facts = set()
    for image, contents in world.items():
        if contents.lean and contents.cves:
            facts.add((image, "", "lean"))
        for cve_id, cve in contents.cves:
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
        if record["lean_tag"]:
            facts.add((image, "", "lean"))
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


KINDS = {"📋": "baseline", "🚨": "alert", "✅": "resolved", "💡": "advice"}
HEADER = re.compile(r"^(📋|🚨|✅|💡) <b>\[[^\]]+\] ([^<]+)</b>")
PACKAGES = re.compile(r"套件</b>: (.+): <code>[^<]*</code> (?:→ <code>([^<]+)</code>|（尚無修補版）)")
PACKAGE = re.compile(r"<code>([^<]+)</code>(?: \(([^)]*)\))?")


def parse_message(text: str) -> tuple[str, str, list[set[tuple]]]:
    """Read a message the way its recipient would: kind, image, and the facts told per CVE."""
    if text.startswith("⚠️"):
        return "failure", "", []
    header = HEADER.match(text)
    if not header:
        return "reply", "", []
    kind, image = KINDS[header[1]], header[2]
    if kind == "advice":
        return kind, image, [{(image, "", "lean")}]
    if kind == "resolved":
        return kind, image, [{(image, cve_id, "resolved")} for cve_id in re.findall(r"CVE-\d+-\d+", text)]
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
    return kind, image, blocks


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
    kev_failed: bool = False
    send_failed: bool = False
    crashed: bool = False
    advice_failed: set[str] = field(default_factory=set)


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
                core.Finding(cve_id, pkg, path, "1.0", "1.1" if fixed else None)
                for cve_id, cve in world[name].cves
                for (pkg, path), fixed in cve.packages
            ),
            digest=world[name].digest,
            hidden=world[name].hidden,
        )

    def fetch_kev():
        if choices.pick(2):
            run.kev_failed = True
            return None
        return frozenset(cve_id for contents in world.values() for cve_id, cve in contents.cves if cve.kev)

    def advise(name, scan, unresolved, want_lean):
        if choices.pick(2):
            run.advice_failed.add(name)
            raise pipeline.AdviceError("advice failed")
        tags = {cve_id: "app:9" for cve_id, cve in world[name].cves if cve.tag and cve_id in unresolved}
        lean = core.Lean("app:1-slim", 0) if want_lean and world[name].lean else None
        return program.upgrade.Advice(tags, lean)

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
        for name, record in state["images"].items():
            check_record(world, run, name, record)
        silent = rebuilt_away(world, run.before, state) - told
        if silent:
            raise Violation(f"R7 fixed by a rebuild but never told: {sorted(silent)}")
        write(json.dumps(state, sort_keys=True))
        if choice == 2:
            raise Crash

    return pipeline.Effects(scan, fetch_kev, send, save, lambda: "T", advise)


def still_there(world: World, name: str) -> set[str]:
    """CVEs in the image now. One that is left only in a hidden package is not fixed either."""
    if name not in world:
        return set()
    return {cve_id for cve_id, _ in world[name].cves} | {key.split("|")[0] for key in world[name].hidden}


def check_record(world: World, run: Run, name: str, record: dict) -> None:
    """Rules about one record at the moment it is written."""
    before = run.before["images"].get(name)
    if before is None:
        if not any(kind == "baseline" and image == name for kind, image, _ in run.delivered):
            raise Violation(f"R1 {name} counts as known although its first summary was not delivered")
    elif record["digest"] != before["digest"]:
        # The changed digest is the only evidence of a rebuild. Once it is noted, nothing may be left to tell.
        left = {key.split("|")[0] for key in record["findings"]} - still_there(world, name)
        if left:
            raise Violation(f"R7 rebuild noted before telling that it fixed {sorted(left)}")


def rebuilt_away(world: World, before: dict, now: dict) -> set[tuple]:
    """CVEs erased from the state although only a rebuild of the tag removed them."""
    out = set()
    for image, record in before["images"].items():
        if image not in world or image not in now["images"] or world[image].digest == record["digest"]:
            continue
        present = still_there(world, image)
        for key in set(record["findings"]) - set(now["images"][image]["findings"]):
            if key.split("|")[0] not in present:
                out.add((image, key.split("|")[0], "resolved"))
    return out


def execute(program, world: World, before: str, max_len: int, choices: Choices) -> Run:
    pipeline = program.pipeline
    disk = [before]
    run = Run(json.loads(before), {}, [], set())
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
        if kind in ("baseline", "alert"):
            require((kind == "baseline") == (image not in before), "R4 baseline sent for a known image, or missing")
        if kind == "resolved":
            require(image in before and world[image].digest != before[image]["digest"], "R2 no rebuild happened")
            for _, cve_id, _ in set().union(*blocks):
                known = any(f[:3] == (image, cve_id, "package") for f in old)
                gone = all(cve_id != i for i, _ in world[image].cves)
                hidden = any(key.startswith(cve_id) for key in world[image].hidden)
                require(known and gone and not hidden, f"R2 {cve_id} was not fixed by the rebuild")
            continue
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
        if image in run.advice_failed:
            still = {f[:2] for f in want} | {(image, "")}
            looked_up = {f for f in was if f[2] in ("tag", "lean") and f[:2] in still}
            want = {f for f in want if f[2] not in ("tag", "lean")} | looked_up
        require(want <= have, f"R5 missed: {sorted(want - have)}")
        extra = {f for f in have - want if f[2] != "tag" and not (f[2] == "lean" and world[image].cves)}
        require(not extra, f"R6 outdated record: {sorted(extra)}")
        require(after[image]["digest"] == world[image].digest, "R6 outdated digest")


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
        except Exception as exc:
            result = Violation(f"R0 the program failed by itself: {exc!r}")
        yield tuple(choices.taken), result
        for i in range(len(prefix), len(choices.taken)):
            for other in range(1, choices.options[i]):
                stack.append((*choices.taken[:i], other))


def explore_state(program, scenario: str, before: str) -> tuple[int, set[str], str | None]:
    """Try every world and failure from one state file. Returns (runs, next states, first violation)."""
    if scenario == "commands":
        return explore_commands(program, before)
    if scenario == "upgrades":
        return explore_upgrades(program, before)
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


# ---------------------------------------------------------------- choosing a tag

TAGS = [
    "latest",
    "1.2",
    "2.0.0",
    "1.3.0-alpine",
    "1.1.9",
    "1.2.10",
    "1.2.2",
    "1.2.9",
    "1.2.1-slim",
    "1.2.1-alpine",
    "1.2.1",
]
NEWER = ["1.2.2", "1.2.9", "1.2.10"]  # the only upgrades for 1.2.1, smallest first
LEANER = ["1.2.1-slim", "1.2.1-alpine"]
CONTENTS = ["scan fails", "unsupported OS", (), (ONE,), (TWO,), (ONE, TWO)]


def worlds_upgrades() -> list[tuple]:
    """What each of the five candidate tags contains."""
    return list(product(CONTENTS, repeat=len(NEWER) + len(LEANER)))


def explore_upgrades(program, before: str) -> tuple[int, set[str], str | None]:
    runs = 0
    for world in worlds_upgrades():
        contents = dict(zip(NEWER + LEANER, world, strict=True))
        for current in ((ONE,), (ONE, TWO)):
            for unresolved in ({ONE}, set(current), set()):
                runs += 1
                try:
                    check_upgrade(program, contents, current, frozenset(unresolved))
                except Exception as exc:  # a Violation, or the program failing by itself
                    detail = f"contents: {contents}\n  current: {current}\n  unresolved: {unresolved}"
                    return runs, {before}, f"{exc}\n  {detail}"
    return runs, {before}, None


def check_upgrade(program, contents: dict, current: tuple[str, ...], unresolved: frozenset[str]) -> None:
    core, pipeline = program.core, program.pipeline
    scanned = []

    def result(cves, unsupported=False):
        return core.ScanResult(tuple(core.Finding(c, "p") for c in cves), os_unsupported=unsupported)

    def scan(name):
        tag = name.removeprefix("host:5000/app:")
        scanned.append(tag)
        require(tag in contents, f"U2 {tag} is not a candidate for 1.2.1")
        if contents[tag] == "scan fails":
            raise pipeline.ScanError("scan failed")
        return result((), True) if contents[tag] == "unsupported OS" else result(contents[tag])

    def require(ok: bool, message: str) -> None:
        if not ok:
            raise Violation(message)

    proven = {tag: set(cves) for tag, cves in contents.items() if isinstance(cves, tuple)}
    try:
        advice = program.upgrade.advise(
            "host:5000/app:1.2.1", result(current), unresolved, True, lambda repository: list(TAGS), scan
        )
    except pipeline.AdviceError:
        require(not proven.keys() & set(scanned), "U4 gave up although a scan succeeded")
        return
    require(len(scanned) == len(set(scanned)) <= 5, "U5 scanned a tag twice, or too many")
    latest = NEWER[-1]
    fixable = unresolved - proven[latest] if latest in proven else set()
    require(set(advice.tags) == fixable, "U3 missed an upgrade, or invented one")
    if fixable:
        (chosen,) = {name.removeprefix("host:5000/app:") for name in advice.tags.values()}
        require(chosen in NEWER, f"U2 {chosen} is not an upgrade of the same kind")
        require(chosen in scanned and chosen in proven, f"U1 suggested {chosen} without proof")
        require(not fixable & proven[chosen], f"U1 {chosen} still has the CVE")
        require(advice.remaining == len(proven[chosen]), "U1 wrong count")
        good = [t in proven and not fixable & proven[t] for t in NEWER]
        if good == sorted(good):  # once fixed, fixed in every later tag
            require(chosen == NEWER[good.index(True)], f"U3 {chosen} is not the smallest upgrade")
    better = [t for t in LEANER if t in proven and len(proven[t]) < len(current)]
    if advice.lean:
        tag = advice.lean.tag.removeprefix("host:5000/app:")
        require(better[:1] == [tag] and tag in scanned, f"U1 {tag} is not better")
        require(advice.lean.criticals == len(proven[tag]), "U1 wrong count")
    else:
        require(not better, "U3 missed a leaner variant")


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
    run = Run(json.loads(state), {}, [], set())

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


SCENARIOS["upgrades"] = (worlds_upgrades, 0)
