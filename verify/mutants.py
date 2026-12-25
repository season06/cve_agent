"""Bugs planted on purpose. A checker that misses any of these proves nothing."""

MUTANTS = {
    "scan failure treated as zero findings": (
        "pipeline",
        "            report.scan_failures[image.name] = str(exc)\n            continue\n",
        "            report.scan_failures[image.name] = str(exc)\n            scan = core.ScanResult(())\n",
    ),
    "stored even though sending failed": (
        "pipeline",
        "        if not _send(message.text, fx, report):\n            continue\n",
        "        _send(message.text, fx, report)\n",
    ),
    "whole image stored after the first message": (
        "pipeline",
        "        for alert in message.alerts:\n",
        "        for alert in plan.alerts:\n",
    ),
    "records keyed by CVE and package name only": (
        "core",
        'return f"{self.cve_id}|{self.pkg_name}|{self.pkg_path}"',
        'return f"{self.cve_id}|{self.pkg_name}|"',
    ),
    "fix release not alerted": ("core", "        events.add(FIX_RELEASED)\n", "        pass\n"),
    "upgrade tag not alerted": ("core", "        events.add(TAG_AVAILABLE)\n", "        pass\n"),
    "KEV listing not alerted": ("core", "        events.add(KEV_LISTED)\n", "        pass\n"),
    "KEV outage read as not listed": ("core", "old_kev if kev is None else cve_id in kev", "cve_id in (kev or ())"),
    "every known CVE alerted again": ("core", "        if events:\n", "        if True:\n"),
    "resolved findings never removed": (
        "pipeline",
        '        for key in plan.gone:\n            del record["findings"][key]\n',
        "",
    ),
    "unlisted image kept": ("pipeline", '            del state["images"][name]\n', "            pass\n"),
    "message claims no fix exists": ("messages", "if fixed else", "if False else"),
    "scan failures not reported": ("pipeline", "    if report.scan_failures:\n", "    if False:\n"),
    "stranger may give commands": (
        "commands",
        '    if str(message["chat"]["id"]) != owner_chat:\n        return\n',
        "",
    ),
    "image added although its scan failed": (
        "commands",
        '        _reply(fx, f"❌ 無法掃描 {label}，沒有加入清單\\n{escape(str(exc)[:300])}")\n        return\n',
        "        fx.add(image)\n        return\n",
    ),
    "stale record hides the summary of a new image": (
        "commands",
        '        state["images"].pop(image.name, None)\n',
        "",
    ),
    "adding one image drops the others": ("commands", "images = [*images, image]", "images = [image]"),
    "removed image keeps its record": (
        "commands",
        "        pipeline.run(left, fx.state(), fx.pipeline, only=frozenset())\n",
        "",
    ),
    "last image can be removed": ("commands", "        if not left:\n", "        if False:\n"),
    "fix by rebuild not told": ("core", "        if rebuilt and", "        if False and"),
    "rebuild forgotten before it is told": (
        "pipeline",
        '        if not plan.resolved:\n            record["digest"] = scan.digest\n        record["last',
        '        record["digest"] = scan.digest\n        record["last',
    ),
    "hidden finding reported as fixed": ("core", ' | {key.split("|", 1)[0] for key in scan.hidden}', ""),
    "CVE left in one package reported as fixed": ("core", " and cve_id not in present", ""),
    "leaner variant suggested every day": (
        "pipeline",
        'want_lean = bool(scan.findings) and not (record and record.get("lean_tag"))',
        "want_lean = bool(scan.findings)",
    ),
    "failed lookup hides the vulnerability": (
        "pipeline",
        "        report.advice_failures[image.name] = str(exc)\n        return scan\n",
        "        report.advice_failures[image.name] = str(exc)\n        return replace(scan, findings=())\n",
    ),
    "suggestion stored without the first summary": (
        "pipeline",
        '        if message.lean and image.name not in state["images"]:\n            continue',
        "        if False:\n            continue",
    ),
    "unsupported OS counted as clean": ("upgrade", "None if result.os_unsupported else ", ""),
    "failed candidate scan counted as clean": (
        "upgrade",
        "            except ScanError:\n                seen[candidate] = None\n",
        "            except ScanError:\n                seen[candidate] = frozenset()\n",
    ),
    "tags compared as text": ("upgrade", "for v in sorted(found)]", "for v in sorted(found, key=str)]"),
    "upgrade crosses the major version": ("upgrade", "parsed[1][0] == version[0] and ", ""),
    "upgrade changes the variant": ("upgrade", " and parsed[2] == variant", ""),
    "bisect keeps an unproven tag": (
        "upgrade",
        "                    low = middle + 1\n",
        "                    high = middle\n",
    ),
    "equal variant called leaner": ("upgrade", "len(have) < now", "len(have) <= now"),
}
