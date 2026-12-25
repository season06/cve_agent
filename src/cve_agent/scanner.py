"""Trivy wrapper: one image in, Critical findings out."""

import json
import os
import subprocess

from cve_agent.core import Finding, ScanResult
from cve_agent.pipeline import ScanError
from cve_agent.store import ROOT

LOCAL_TRIVY = ROOT / ".tools" / "trivy"
SEVERITY = "CRITICAL"


def scan(image: str, platform: str, hide: frozenset[str] = frozenset(), timeout: int = 900) -> ScanResult:
    trivy = os.environ.get("TRIVY_BIN", str(LOCAL_TRIVY))
    cmd = [trivy, "image", "--quiet", "--format", "json", "--scanners", "vuln", "--severity", SEVERITY]
    cmd += ["--image-src", "remote", "--platform", platform, "--", image]
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise ScanError(f"timed out after {timeout}s") from exc
    except OSError as exc:
        raise ScanError(f"cannot run trivy: {exc}") from exc
    if done.returncode != 0:
        lines = done.stderr.strip().splitlines()
        raise ScanError(lines[-1].lstrip("\t *") if lines else f"trivy exited with {done.returncode}")
    try:
        return parse(json.loads(done.stdout), hide)
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise ScanError(f"unexpected trivy output: {exc!r}") from exc


def parse(report: dict, hide: frozenset[str] = frozenset()) -> ScanResult:
    metadata = report["Metadata"]
    found: dict[str, Finding] = {}
    for result in report.get("Results") or []:
        for vuln in result.get("Vulnerabilities") or []:
            if vuln["Severity"] != SEVERITY:
                continue
            finding = _finding(result, vuln)
            same = found.get(finding.key)
            found[finding.key] = _combine(same, finding) if same else finding
    digests = metadata.get("RepoDigests") or [""]
    return ScanResult(
        findings=tuple(f for f in found.values() if f.pkg_name not in hide),
        hidden=frozenset(f.key for f in found.values() if f.pkg_name in hide),
        digest=digests[0].rpartition("@")[2],
        os_unsupported=bool((metadata.get("OS") or {}).get("EOSL")),
    )


def _finding(result: dict, vuln: dict) -> Finding:
    # Go binaries carry no PkgPath; the binary's path is the result target instead.
    path = vuln.get("PkgPath") or (result["Target"] if result.get("Class") == "lang-pkgs" else "")
    return Finding(
        cve_id=vuln["VulnerabilityID"],
        pkg_name=vuln["PkgName"],
        pkg_path=path,
        installed_version=vuln.get("InstalledVersion") or "",
        fixed_version=vuln.get("FixedVersion") or None,
        cvss=_cvss(vuln.get("CVSS") or {}),
        title=vuln.get("Title") or "",
        url=vuln.get("PrimaryURL") or "",
    )


def _combine(a: Finding, b: Finding) -> Finding:
    """Same package installed in two versions: fixed only when both have a fix."""
    if a.installed_version == b.installed_version:
        return a
    fixed = ", ".join(sorted({a.fixed_version, b.fixed_version})) if a.fixed_version and b.fixed_version else None
    return Finding(
        cve_id=a.cve_id,
        pkg_name=a.pkg_name,
        pkg_path=a.pkg_path,
        installed_version=", ".join(sorted({a.installed_version, b.installed_version})),
        fixed_version=fixed,
        cvss=a.cvss,
        title=a.title,
        url=a.url,
    )


def _cvss(sources: dict) -> float | None:
    ordered = [sources["nvd"]] if "nvd" in sources else []
    ordered += [score for name, score in sorted(sources.items()) if name != "nvd"]
    for score in ordered:
        for field in ("V3Score", "V40Score"):
            if score.get(field):
                return score[field]
    return None
