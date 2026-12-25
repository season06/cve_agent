"""Check every rule, then check that every planted bug is caught.

uv run python -m verify [--jobs N] [part ...]     parts can run side by side; no part named means all of them
Exit code 0 only if all named parts pass.
"""

import argparse
import time
from concurrent.futures import ProcessPoolExecutor

from verify.model import SCENARIOS, explore_state, initial_state, load_program
from verify.mutants import MUTANTS

_program = None


def _init() -> None:
    global _program
    _program = load_program()


def _explore(task: tuple[str, str]):
    return explore_state(_program, *task)


def _hunt(name: str) -> tuple[str, str | None]:
    """Search the program with one planted bug until a rule breaks."""
    program = load_program((MUTANTS[name],))
    # Where the bug lives tells which scenario can show it; the others would only take time.
    only = {"upgrade": ["upgrades"], "commands": ["commands"]}.get(MUTANTS[name][0])
    # The largest scenario goes last: nearly every bug shows in a small one.
    for scenario in only or sorted(SCENARIOS, key=lambda s: s == "messages"):
        seen = {initial_state(program, scenario)}
        queue = list(seen)
        while queue:
            _, reached, violation = explore_state(program, scenario, queue.pop(0))
            if violation:
                return name, f"{scenario}: {violation.splitlines()[0]}"
            queue += sorted(reached - seen)
            seen |= reached
    return name, None


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m verify", description=__doc__)
    parser.add_argument("--jobs", type=int, default=4)
    parts = [*SCENARIOS, "mutants"]
    parser.add_argument("parts", nargs="*", metavar="part", help=f"any of: {', '.join(parts)}")
    args = parser.parse_args()
    if unknown := set(args.parts) - set(parts):
        parser.error(f"unknown part: {', '.join(sorted(unknown))}")
    parts = args.parts or parts
    ok = True
    with ProcessPoolExecutor(args.jobs, initializer=_init) as pool:
        for scenario, (worlds, _) in SCENARIOS.items():
            if scenario not in parts:
                continue
            start, total = time.monotonic(), 0
            seen = {initial_state(load_program(), scenario)}
            frontier = sorted(seen)
            violation = None
            while frontier and not violation:
                found = set()
                for runs, reached, bad in pool.map(_explore, [(scenario, s) for s in frontier]):
                    total += runs
                    found |= reached
                    violation = violation or bad
                frontier = sorted(found - seen)
                seen |= found
            print(
                f"{'FAIL' if violation else 'ok  '} {scenario}: {len(worlds())} worlds x {len(seen)} states, "
                f"{total} runs, {time.monotonic() - start:.0f}s",
                flush=True,
            )
            if violation:
                ok = False
                print(violation)
        for name, caught in pool.map(_hunt, MUTANTS if "mutants" in parts else ()):
            print(f"{'ok   caught' if caught else 'FAIL missed'}: {name}" + (f" [{caught}]" if caught else ""))
            ok = ok and caught is not None
    print(f"{'VERIFIED' if ok else 'NOT VERIFIED'}: {', '.join(parts)}")
    return 0 if ok else 1
