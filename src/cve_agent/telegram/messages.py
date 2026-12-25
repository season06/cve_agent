"""Telegram HTML rendering. Every dynamic value is escaped."""

from html import escape
from typing import NamedTuple

from cve_agent import core

MAX_LEN = 4096
MAX_PACKAGES = 8
MAX_TITLE = 300

EVENT_LABELS = {
    core.NEW: "新漏洞",
    core.FIX_RELEASED: "修補版已釋出",
    core.TAG_AVAILABLE: "可升級的 Image 已發布",
    core.KEV_LISTED: "新列入 CISA KEV",
}


class Message(NamedTuple):
    """A text and what it tells. They travel together so that storage follows delivery."""

    text: str
    alerts: list[core.CveAlert] = []
    resolved: list[str] = []
    lean: core.Lean | None = None


def _code(value: str) -> str:
    return f"<code>{escape(value)}</code>"


def _shorten(value: str, limit: int) -> str:
    return value if len(value) <= limit else value[: limit - 1] + "…"


def _packages(findings) -> list[str]:
    groups: dict[tuple, list[str]] = {}
    for f in findings[:MAX_PACKAGES]:
        name = _code(f.pkg_name) + (f" ({escape(_shorten(f.pkg_path, 80))})" if f.pkg_path else "")
        groups.setdefault((f.installed_version, f.fixed_version), []).append(name)
    lines = []
    for (installed, fixed), names in groups.items():
        target = f"→ {_code(_shorten(fixed, 80))}" if fixed else "（尚無修補版）"
        lines.append(f"• <b>套件</b>: {'、'.join(names)}: {_code(_shorten(installed, 80))} {target}")
    if len(findings) > MAX_PACKAGES:
        lines.append(f"• 另有 {len(findings) - MAX_PACKAGES} 個受影響套件")
    return lines


def render_alert(alert: core.CveAlert, *, baseline: bool) -> str:
    first = alert.findings[0]
    records = list(alert.records.values())
    cvss = next((f.cvss for f in alert.findings if f.cvss is not None), None)
    kev = {True: "是", False: "否", None: "未知"}[records[0]["in_kev"]]
    cve = escape(alert.cve_id)
    link = f'<a href="{escape(first.url)}">{cve}</a>' if first.url else cve
    lines = [f"<b>{link}</b>"]
    if not baseline:
        lines[0] += " " + "、".join(label for event, label in EVENT_LABELS.items() if event in alert.events)
    lines.append(f"• CVSS {cvss if cvss is not None else '未提供'} / CISA KEV: {kev}")
    lines += _packages(alert.findings)
    tag = next((r["recommended_tag"] for r in records if r["recommended_tag"]), None)
    if tag:
        left = {None: "", 0: "（升級後沒有 Critical CVE）"}.get(
            first.remaining, f"（升級後仍有 {first.remaining} 個 Critical CVE）"
        )
        lines.append(f"• <b>建議升級 Image</b>: {_code(tag)}{left}")
    if first.title and not baseline:
        lines.append(f"• <b>說明</b>: {escape(_shorten(first.title, MAX_TITLE))}")
    return "\n".join(lines)


def render_image(image, scan: core.ScanResult, plan: core.ImagePlan, max_len: int = MAX_LEN) -> list[Message]:
    name = f"{escape(image.name)}</b>" + (f" ({escape(image.service)})" if image.service else "")
    out = []

    if plan.baseline or plan.alerts:
        header = f"🚨 <b>[Critical CVE 警報] {name}"
        if plan.baseline:
            count = f"目前有 {len(plan.alerts)} 個 Critical CVE" if plan.alerts else "目前沒有 Critical CVE"
            header = f"📋 <b>[開始追蹤] {name}\n{count}"
            if scan.hidden:
                header += f"\n另有 {len({k.split('|', 1)[0] for k in scan.hidden})} 個在隱藏的套件中，未列出"
            if scan.os_unsupported:
                header += "\n⚠️ 此 Image 的作業系統已停止支援，掃描結果可能不完整"
        blocks = [("\n\n" + render_alert(alert, baseline=plan.baseline), alert) for alert in plan.alerts]
        out += [Message(text, alerts=alerts) for text, alerts in _pack(header, blocks, max_len)]

    if plan.resolved:
        header = f"✅ <b>[已修復] {name}\n這個 Tag 已重新建置，掃描不再回報以下 CVE。重新拉取並部署即可："
        blocks = [(f"\n• {_code(cve_id)}", cve_id) for cve_id in plan.resolved]
        out += [Message(text, resolved=cves) for text, cves in _pack(header, blocks, max_len)]

    if plan.lean:
        now = len({f.cve_id for f in scan.findings})
        text = (
            f"💡 <b>[版本建議] {name}\n{_code(plan.lean.tag)} 只有 {plan.lean.criticals} 個 Critical CVE，"
            f"目前的版本有 {now} 個。\n精簡版少了部分工具和函式庫，更換前請先測試。"
        )
        out.append(Message(text, lean=plan.lean))
    return out


def _pack(header: str, blocks: list[tuple], max_len: int) -> list[tuple[str, list]]:
    """Fill messages up to max_len, repeating the header. Always returns at least one."""
    out = []
    text, items = header, []
    for block, item in blocks:
        if items and len(text) + len(block) > max_len:
            out.append((text, items))
            text, items = header, []
        text += block
        items.append(item)
    out.append((text, items))
    return out


def render_failures(failures: dict[str, str]) -> str:
    lines = [f"• {_code(name)}: {escape(_shorten(reason, 200))}" for name, reason in list(failures.items())[:10]]
    if len(failures) > 10:
        lines.append(f"• 另有 {len(failures) - 10} 個")
    return "⚠️ <b>[掃描失敗]</b> 以下 Image 這次沒有結果，原有紀錄保持不變\n" + "\n".join(lines)
