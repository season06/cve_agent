"""Pure decision logic: what changed, what must be told, what may be stored.

No I/O here. verify/ runs this module and pipeline.py exhaustively, so every rule about
"when do we alert" belongs in this file and nowhere else.
"""

from dataclasses import dataclass, field
from typing import NamedTuple

NEW = "new"
FIX_RELEASED = "fix_released"
TAG_AVAILABLE = "tag_available"
KEV_LISTED = "kev_listed"


@dataclass(frozen=True)
class Finding:
    """One Critical vulnerability in one package of one image, as observed by a scan."""

    cve_id: str
    pkg_name: str
    pkg_path: str = ""
    installed_version: str = ""
    fixed_version: str | None = None
    recommended_tag: str | None = None
    remaining: int | None = None  # Critical CVEs in recommended_tag, known only when it was just looked up
    cvss: float | None = None
    title: str = ""
    url: str = ""

    @property
    def key(self) -> str:
        # One CVE often hits several packages, so the CVE id alone is not unique.
        return f"{self.cve_id}|{self.pkg_name}|{self.pkg_path}"


class Lean(NamedTuple):
    """A variant of the same version with fewer Critical CVEs."""

    tag: str
    criticals: int


@dataclass(frozen=True)
class ScanResult:
    findings: tuple[Finding, ...]
    digest: str = ""
    os_unsupported: bool = False
    hidden: frozenset[str] = frozenset()  # keys of findings in packages the owner chose to hide
    lean: Lean | None = None  # looked up only while the record has none


@dataclass
class CveAlert:
    """Everything one message block says about a CVE, plus the records it entitles us to store."""

    cve_id: str
    findings: list[Finding]
    records: dict[str, dict]
    events: set[str]


@dataclass
class ImagePlan:
    baseline: bool
    alerts: list[CveAlert] = field(default_factory=list)
    silent: dict[str, dict] = field(default_factory=dict)
    gone: list[str] = field(default_factory=list)  # forget without a message
    resolved: dict[str, list[str]] = field(default_factory=dict)  # CVE id -> keys; the tag was rebuilt without it
    lean: Lean | None = None  # not told yet


def cve_facts(cve_id: str, findings: list[Finding], known: dict[str, dict], kev: frozenset[str] | None):
    """KEV status and upgrade tag belong to the CVE, so all its packages share one value.

    Unknown inputs (None) never erase what we already know.
    """
    old = [r for key, r in known.items() if key.split("|", 1)[0] == cve_id]
    old_tag = next((r["recommended_tag"] for r in old if r["recommended_tag"]), None)
    old_kev = next((r["in_kev"] for r in old if r["in_kev"] is not None), None)
    tag = next((f.recommended_tag for f in findings if f.recommended_tag), None) or old_tag
    return tag, old_kev if kev is None else cve_id in kev


def events_between(prev: dict | None, new: dict) -> set[str]:
    if prev is None:
        return {NEW}
    events = set()
    if new["fixed_version"] and not prev["fixed_version"]:
        events.add(FIX_RELEASED)
    if new["recommended_tag"] and not prev["recommended_tag"]:
        events.add(TAG_AVAILABLE)
    if new["in_kev"] and not prev["in_kev"]:
        events.add(KEV_LISTED)
    return events


def plan_image(record: dict | None, scan: ScanResult, kev: frozenset[str] | None) -> ImagePlan:
    """Compare a successful scan with the stored record. kev is None when the catalog is unavailable."""
    known = record["findings"] if record else {}
    by_cve: dict[str, list[Finding]] = {}
    for finding in sorted(scan.findings, key=lambda f: f.key):
        by_cve.setdefault(finding.cve_id, []).append(finding)

    plan = ImagePlan(baseline=record is None)
    for cve_id, findings in by_cve.items():
        tag, in_kev = cve_facts(cve_id, findings, known, kev)
        records = {
            f.key: {
                "installed_version": f.installed_version,
                "fixed_version": f.fixed_version,
                "recommended_tag": tag,
                "in_kev": in_kev,
            }
            for f in findings
        }
        events = set().union(*(events_between(known.get(k), r) for k, r in records.items()))
        if events:
            plan.alerts.append(CveAlert(cve_id, findings, records, events))
        else:
            plan.silent.update(records)
    rebuilt = bool(record and scan.digest and record["digest"] and scan.digest != record["digest"])
    # A CVE that remains in any package, even a hidden one, is not fixed.
    present = set(by_cve) | {key.split("|", 1)[0] for key in scan.hidden}
    for key in sorted(set(known) - {f.key for f in scan.findings}):
        cve_id = key.split("|", 1)[0]
        if rebuilt and cve_id not in present:
            plan.resolved.setdefault(cve_id, []).append(key)
        else:
            plan.gone.append(key)
    plan.lean = scan.lean
    return plan
