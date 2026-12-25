"""One run over the watchlist. All side effects come in through Effects so verify/ can drive this code."""

import copy
from collections.abc import Callable
from dataclasses import dataclass, field, replace

from cve_agent import core
from cve_agent.telegram import messages


class ScanError(Exception):
    pass


class SendError(Exception):
    pass


class AdviceError(Exception):
    pass


@dataclass(frozen=True)
class Image:
    name: str
    service: str = ""
    owner: str = ""


@dataclass
class Effects:
    scan: Callable[[str], core.ScanResult]  # raises ScanError
    fetch_kev: Callable[[], frozenset[str] | None]  # None when unavailable
    send: Callable[[str], None]  # raises SendError unless the message was accepted
    save: Callable[[dict], None]  # atomic: the old state or the new one, never a mix
    now: Callable[[], str]
    # (image, scan, CVEs without a known upgrade, look for a leaner variant) -> upgrade.Advice; raises AdviceError
    advise: Callable[[str, core.ScanResult, frozenset[str], bool], object]


@dataclass
class Report:
    sent: int = 0
    scan_failures: dict[str, str] = field(default_factory=dict)
    send_failures: int = 0
    advice_failures: dict[str, str] = field(default_factory=dict)
    kev_available: bool = True

    @property
    def ok(self) -> bool:
        failures = self.scan_failures or self.send_failures or self.advice_failures
        return not failures and self.kev_available


def empty_state() -> dict:
    return {"schema_version": 1, "images": {}}


def run(
    images: list[Image],
    state: dict,
    fx: Effects,
    max_len: int = messages.MAX_LEN,
    only: frozenset[str] | None = None,
) -> Report:
    """Process the watchlist. images is always the full list; only limits which of them are scanned."""
    state = copy.deepcopy(state)
    report = Report()

    dropped = set(state["images"]) - {i.name for i in images}
    if dropped:
        for name in dropped:
            del state["images"][name]
        fx.save(state)

    targets = [i for i in images if only is None or i.name in only]
    if not targets:
        return report
    kev = fx.fetch_kev()
    report.kev_available = kev is not None

    for image in targets:
        try:
            scan = fx.scan(image.name)
        except ScanError as exc:
            # A failed scan says nothing about the image, so its record must stay as it is.
            report.scan_failures[image.name] = str(exc)
            continue
        scan = _with_advice(image, scan, state["images"].get(image.name), fx, report)
        _process_image(image, scan, kev, state, fx, report, max_len)

    if report.scan_failures:
        _send(messages.render_failures(report.scan_failures), fx, report)
    return report


def _with_advice(image, scan, record, fx, report) -> core.ScanResult:
    """Add upgrade suggestions, looking up only what is still unknown."""
    known = record["findings"] if record else {}
    solved = {key.split("|", 1)[0] for key, r in known.items() if r["recommended_tag"]}
    unresolved = frozenset(f.cve_id for f in scan.findings) - solved
    want_lean = bool(scan.findings) and not (record and record.get("lean_tag"))
    if not unresolved and not want_lean:
        return scan
    try:
        advice = fx.advise(image.name, scan, unresolved, want_lean)
    except AdviceError as exc:
        # The vulnerabilities themselves must still be reported. The next run looks again.
        report.advice_failures[image.name] = str(exc)
        return scan
    findings = tuple(
        replace(f, recommended_tag=advice.tags[f.cve_id], remaining=advice.remaining) if f.cve_id in advice.tags else f
        for f in scan.findings
    )
    return replace(scan, findings=findings, lean=advice.lean)


def _process_image(image, scan, kev, state, fx, report, max_len) -> None:
    record = state["images"].get(image.name)
    plan = core.plan_image(record, scan, kev)

    if record is not None:
        for key in plan.gone:
            del record["findings"][key]
        for key, new in plan.silent.items():
            record["findings"][key] = {**new, "notified_at": record["findings"][key]["notified_at"]}
        if not scan.findings:
            record["lean_tag"] = None
        if not plan.resolved:
            record["digest"] = scan.digest
        record["last_scanned_at"] = fx.now()
        fx.save(state)

    for message in messages.render_image(image, scan, plan, max_len):
        if message.lean and image.name not in state["images"]:
            continue  # the first summary was not delivered, so the next run starts over with it
        if not _send(message.text, fx, report):
            continue
        # Only now may the facts in this message be stored. The next run repeats whatever was not stored.
        now = fx.now()
        record = state["images"].setdefault(
            image.name, {"digest": scan.digest, "last_scanned_at": now, "lean_tag": None, "findings": {}}
        )
        for alert in message.alerts:
            for key, new in alert.records.items():
                record["findings"][key] = {**new, "notified_at": now}
        for cve_id in message.resolved:
            for key in plan.resolved.pop(cve_id):
                del record["findings"][key]
        if message.lean:
            record["lean_tag"] = message.lean.tag
        if not plan.resolved:
            # The old digest is the evidence of a rebuild, so it stays until every resolved CVE is told.
            record["digest"] = scan.digest
        fx.save(state)


def _send(text: str, fx: Effects, report: Report) -> bool:
    try:
        fx.send(text)
    except SendError:
        report.send_failures += 1
        return False
    report.sent += 1
    return True
