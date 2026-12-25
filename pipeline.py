"""One run over the watchlist. All side effects come in through Effects so verify/ can drive this code."""

import copy
from collections.abc import Callable
from dataclasses import dataclass, field

import core
import messages


class ScanError(Exception):
    pass


class SendError(Exception):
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


@dataclass
class Report:
    sent: int = 0
    scan_failures: dict[str, str] = field(default_factory=dict)
    send_failures: int = 0
    kev_available: bool = True

    @property
    def ok(self) -> bool:
        return not self.scan_failures and not self.send_failures and self.kev_available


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
        _process_image(image, scan, kev, state, fx, report, max_len)

    if report.scan_failures:
        _send(messages.render_failures(report.scan_failures), fx, report)
    return report


def _process_image(image, scan, kev, state, fx, report, max_len) -> None:
    record = state["images"].get(image.name)
    plan = core.plan_image(record, scan, kev)

    if record is not None:
        for key in plan.gone:
            del record["findings"][key]
        for key, new in plan.silent.items():
            record["findings"][key] = {**new, "notified_at": record["findings"][key]["notified_at"]}
        record["digest"] = scan.digest
        record["last_scanned_at"] = fx.now()
        fx.save(state)

    for text, alerts in messages.render_image(image, scan, plan, kev, max_len):
        if not _send(text, fx, report):
            continue
        # Only now may the facts in this message be stored. The next run repeats whatever was not stored.
        now = fx.now()
        record = state["images"].setdefault(image.name, {"digest": scan.digest, "last_scanned_at": now, "findings": {}})
        for alert in alerts:
            for key, new in alert.records.items():
                record["findings"][key] = {**new, "notified_at": now}
        fx.save(state)


def _send(text: str, fx: Effects, report: Report) -> bool:
    try:
        fx.send(text)
    except SendError:
        report.send_failures += 1
        return False
    report.sent += 1
    return True
