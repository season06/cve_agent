"""Bugs planted on purpose. A checker that misses any of these proves nothing."""

MUTANTS = {
    "scan failure treated as zero findings": (
        "pipeline",
        "            report.scan_failures[image.name] = str(exc)\n            continue\n",
        "            report.scan_failures[image.name] = str(exc)\n            scan = core.ScanResult(())\n",
    ),
    "stored even though sending failed": (
        "pipeline",
        "        if not _send(text, fx, report):\n            continue\n",
        "        _send(text, fx, report)\n",
    ),
    "whole image stored after the first message": (
        "pipeline",
        "        for alert in alerts:\n",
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
    "resolved findings never removed": ("pipeline", '            del record["findings"][key]\n', "            pass\n"),
    "unlisted image kept": ("pipeline", '            del state["images"][name]\n', "            pass\n"),
    "message claims no fix exists": ("messages", "if fixed else", "if False else"),
    "scan failures not reported": ("pipeline", "    if report.scan_failures:\n", "    if False:\n"),
}
