"""Find a better tag for an image. A tag is only ever suggested after Trivy has scanned that very tag."""

import re
from collections.abc import Callable
from dataclasses import dataclass, field

from cve_agent.core import Lean, ScanResult
from cve_agent.pipeline import AdviceError, ScanError

_TAG = re.compile(r"(v?)(\d+(?:\.\d+)*)((?:-[A-Za-z][\w.-]*)?)")


@dataclass(frozen=True)
class Advice:
    tags: dict[str, str] = field(default_factory=dict)  # CVE id -> full image name that no longer has it
    lean: Lean | None = None
    remaining: int | None = None  # Critical CVEs still in the suggested upgrade


def _parse(tag: str):
    """v1.25.4-alpine -> ("v", (1, 25, 4), "-alpine"). None for tags without a version, such as latest."""
    match = _TAG.fullmatch(tag)
    if not match:
        return None
    return match[1], tuple(int(n) for n in match[2].split(".")), match[3]


def newer_tags(tag: str, tags: list[str]) -> list[str]:
    """Later versions written the same way: same major version, same variant, same number of parts."""
    current = _parse(tag)
    if not current:
        return []
    prefix, version, variant = current
    found = {}
    for other in tags:
        parsed = _parse(other)
        if parsed and parsed[0] == prefix and parsed[2] == variant and len(parsed[1]) == len(version):
            if parsed[1][0] == version[0] and parsed[1] > version:
                found[parsed[1]] = other
    return [found[v] for v in sorted(found)]


def leaner_tags(tag: str, tags: list[str]) -> list[str]:
    """The same version with fewer packages. slim comes first: it keeps the distribution, alpine does not."""
    current = _parse(tag)
    if not current or "slim" in current[2] or "alpine" in current[2]:
        return []
    base = tag.removesuffix(current[2])
    options = [f"{base}-slim{current[2]}"] + ([f"{base}-alpine"] if not current[2] else [])
    return [t for t in options if t in tags]


def advise(
    image: str,
    current: ScanResult,
    unresolved: frozenset[str],
    want_lean: bool,
    list_tags: Callable[[str], list[str]],
    scan: Callable[[str], ScanResult],
) -> Advice:
    """list_tags raises AdviceError, scan raises ScanError."""
    repository, _, tag = image.rpartition(":")
    tags = list_tags(repository)
    seen: dict[str, frozenset[str] | None] = {}

    def criticals(candidate: str) -> frozenset[str] | None:
        """The Critical CVEs in a tag, or None when the scan proves nothing about it."""
        if candidate not in seen:
            try:
                result = scan(f"{repository}:{candidate}")
                # Without security support there are no advisories, so "no findings" would be a false comfort.
                seen[candidate] = None if result.os_unsupported else frozenset(f.cve_id for f in result.findings)
            except ScanError:
                seen[candidate] = None
        return seen[candidate]

    found: dict[str, str] = {}
    remaining = None
    newer = newer_tags(tag, tags)
    if unresolved and newer:
        # The latest tag shows what can be fixed at all. Then bisect for the smallest tag that fixes as much.
        latest = criticals(newer[-1])
        fixable = unresolved - latest if latest is not None else frozenset()
        if fixable:
            low, high = 0, len(newer) - 1  # newer[high] is always a tag that was scanned and is good
            while low < high:
                middle = (low + high) // 2
                have = criticals(newer[middle])
                if have is not None and not fixable & have:
                    high = middle
                else:
                    low = middle + 1
            found = dict.fromkeys(fixable, f"{repository}:{newer[high]}")
            remaining = len(criticals(newer[high]))

    lean = None
    if want_lean:
        now = len({f.cve_id for f in current.findings})
        for candidate in leaner_tags(tag, tags):
            have = criticals(candidate)
            if have is not None and len(have) < now:
                lean = Lean(f"{repository}:{candidate}", len(have))
                break

    if seen and all(have is None for have in seen.values()):
        raise AdviceError("no candidate tag could be scanned")
    return Advice(found, lean, remaining)
