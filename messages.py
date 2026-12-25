"""Telegram HTML rendering. Every dynamic value is escaped."""

from html import escape

import core

MAX_LEN = 4096
MAX_PACKAGES = 8
MAX_TITLE = 300

EVENT_LABELS = {
    core.NEW: "新漏洞",
    core.FIX_RELEASED: "修補版已釋出",
    core.TAG_AVAILABLE: "可升級的 Image 已發布",
    core.KEV_LISTED: "新列入 CISA KEV",
}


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
        lines.append(f"• <b>建議升級 Image</b>: {_code(tag)}")
    if first.title and not baseline:
        lines.append(f"• <b>說明</b>: {escape(_shorten(first.title, MAX_TITLE))}")
    return "\n".join(lines)


def render_image(image, scan: core.ScanResult, plan: core.ImagePlan, kev, max_len: int = MAX_LEN):
    """Return [(text, alerts in that text)]. Text and alerts travel together so storage follows delivery."""
    if not plan.baseline and not plan.alerts:
        return []
    service = f" ({escape(image.service)})" if image.service else ""
    if plan.baseline:
        count = f"目前有 {len(plan.alerts)} 個 Critical CVE" if plan.alerts else "目前沒有 Critical CVE"
        header = f"📋 <b>[開始追蹤] {escape(image.name)}</b>{service}\n{count}"
    else:
        header = f"🚨 <b>[Critical CVE 警報] {escape(image.name)}</b>{service}"
    if plan.baseline and scan.os_unsupported:
        header += "\n⚠️ 此 Image 的作業系統已停止支援，掃描結果可能不完整"

    out = []
    text, alerts = header, []
    for alert in plan.alerts:
        block = "\n\n" + render_alert(alert, baseline=plan.baseline)
        if alerts and len(text) + len(block) > max_len:
            out.append((text, alerts))
            text, alerts = header, []
        text += block
        alerts.append(alert)
    out.append((text, alerts))
    return out


def render_failures(failures: dict[str, str]) -> str:
    lines = [f"• {_code(name)}: {escape(_shorten(reason, 200))}" for name, reason in list(failures.items())[:10]]
    if len(failures) > 10:
        lines.append(f"• 另有 {len(failures) - 10} 個")
    return "⚠️ <b>[掃描失敗]</b> 以下 Image 這次沒有結果，原有紀錄保持不變\n" + "\n".join(lines)
