"""The parts verify/ replaces with fakes: Trivy output, Telegram, KEV and files."""

import json
import subprocess

import httpx
import pytest

from cve_agent import core, lookups, scanner, store
from cve_agent.pipeline import Image, ScanError, SendError
from cve_agent.telegram import messages
from cve_agent.telegram.client import Telegram


def vuln(**kw):
    base = {"VulnerabilityID": "CVE-2026-0001", "PkgName": "stdlib", "InstalledVersion": "1", "Severity": "CRITICAL"}
    return base | kw


def report(*results, **metadata):
    return {"Metadata": {"RepoDigests": ["python@sha256:abc"]} | metadata, "Results": list(results)}


def test_parse_keeps_critical_only_and_separates_go_binaries():
    scan = scanner.parse(
        report(
            {
                "Target": "python:3.12 (debian 13)",
                "Class": "os-pkgs",
                "Vulnerabilities": [vuln(), vuln(PkgName="x", Severity="HIGH")],
            },
            {"Target": "bin/a", "Class": "lang-pkgs", "Vulnerabilities": [vuln(FixedVersion="2")]},
            {"Target": "bin/b", "Class": "lang-pkgs", "Vulnerabilities": [vuln()]},
            {"Target": "Python", "Class": "lang-pkgs"},
        )
    )
    assert {(f.key, f.fixed_version) for f in scan.findings} == {
        ("CVE-2026-0001|stdlib|", None),
        ("CVE-2026-0001|stdlib|bin/a", "2"),
        ("CVE-2026-0001|stdlib|bin/b", None),
    }
    assert scan.digest == "sha256:abc"


def test_parse_same_package_in_two_versions_is_fixed_only_when_both_are():
    result = {"Target": "t", "Class": "os-pkgs"}
    one = scanner.parse(report(result | {"Vulnerabilities": [vuln(FixedVersion="3"), vuln(InstalledVersion="2")]}))
    assert [(f.installed_version, f.fixed_version) for f in one.findings] == [("1, 2", None)]


def test_parse_reports_unsupported_os():
    assert scanner.parse(report(OS={"Family": "debian", "EOSL": True})).os_unsupported


@pytest.mark.parametrize("code,out", [(1, ""), (0, "not json"), (0, "{}"), (0, "[]"), (0, '{"Metadata": null}')])
def test_bad_trivy_result_is_a_scan_error_not_an_empty_result(monkeypatch, code, out):
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, code, out, "boom"))
    with pytest.raises(ScanError):
        scanner.scan("python:3.12", "linux/amd64")


def test_missing_trivy_is_a_scan_error(monkeypatch):
    monkeypatch.setenv("TRIVY_BIN", "/nonexistent/trivy")
    with pytest.raises(ScanError):
        scanner.scan("python:3.12", "linux/amd64")


def telegram(*replies):
    replies, sent, slept = list(replies), [], []

    def handle(request):
        sent.append(json.loads(request.content))
        reply = replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply

    bot = Telegram("SECRET", "42", httpx.Client(transport=httpx.MockTransport(handle)), slept.append)
    return bot, sent, slept


def test_telegram_success_and_rate_limit():
    limited = httpx.Response(429, json={"ok": False, "parameters": {"retry_after": 7}})
    bot, sent, slept = telegram(limited, httpx.Response(200, json={"ok": True}))
    bot.send("<b>hi</b>")
    assert slept == [7] and len(sent) == 2
    assert (sent[0]["chat_id"], sent[0]["parse_mode"], sent[0]["text"]) == ("42", "HTML", "<b>hi</b>")


@pytest.mark.parametrize(
    "reply",
    [
        httpx.Response(200, json={"ok": False}),
        httpx.Response(400, json={"ok": False, "description": "can't parse entities"}),
        httpx.Response(502, text="bad gateway"),
        httpx.ConnectError("failed for https://api.telegram.org/botSECRET/sendMessage"),
    ],
)
def test_telegram_failure_raises_without_the_token(reply):
    bot, _, _ = telegram(reply)
    with pytest.raises(SendError) as caught:
        bot.send("hi")
    assert "SECRET" not in str(caught.value) and caught.value.__cause__ is None


@pytest.mark.parametrize(
    "reply,expected",
    [
        (httpx.Response(200, json={"vulnerabilities": [{"cveID": "CVE-1"}]}), frozenset({"CVE-1"})),
        (httpx.Response(200, json={"vulnerabilities": []}), None),
        (httpx.Response(403, text="denied"), None),
        (httpx.Response(200, text="<html>"), None),
    ],
)
def test_kev_outage_is_unknown_not_empty(monkeypatch, reply, expected):
    reply.request = httpx.Request("GET", lookups.KEV_URL)
    monkeypatch.setattr(httpx, "get", lambda *a, **k: reply)
    assert lookups.fetch_kev() == expected


def test_interrupted_write_keeps_the_old_state(tmp_path, monkeypatch):
    path = tmp_path / "state.json"
    old = {"schema_version": 1, "images": {"a": {}}}
    store.save_state(path, old)
    monkeypatch.setattr(store.os, "replace", lambda *a: (_ for _ in ()).throw(KeyboardInterrupt))
    with pytest.raises(KeyboardInterrupt):
        store.save_state(path, {"schema_version": 1, "images": {}})
    assert store.load_state(path) == old


@pytest.mark.parametrize("text", ["", "{", "[]", '{"schema_version": 2, "images": {}}'])
def test_damaged_state_is_an_error_not_a_first_run(tmp_path, text):
    path = tmp_path / "state.json"
    path.write_text(text)
    with pytest.raises(store.ConfigError):
        store.load_state(path)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "images: []",
        "platform: x\nimages: []",
        "platform: x\nimages:\n",
        "platform: x\nimages: [{name: a}, {name: a}]",
    ],
)
def test_broken_watchlist_is_rejected(tmp_path, text):
    path = tmp_path / "watchlist.yaml"
    path.write_text(text)
    with pytest.raises(store.ConfigError):
        store.load_watchlist(path)


def test_the_real_watchlist_loads():
    platform, _, images = store.load_watchlist(store.WATCHLIST)
    assert platform and images


def test_messages_escape_and_stay_within_the_limit():
    findings = tuple(
        core.Finding(f"CVE-2026-{i:04}", f"pkg{j}", "p<&>" * 60, "1<2", "3" * 200, title="<script>&" * 200)
        for i in range(30)
        for j in range(20)
    )
    scan = core.ScanResult(findings)
    for record in (None, {"findings": {}}):
        plan = core.plan_image(record, scan, frozenset())
        parts = messages.render_image(Image("app:1", "a & b"), scan, plan)
        assert sum(len(m.alerts) for m in parts) == 30
        for text in (m.text for m in parts):
            assert len(text) <= messages.MAX_LEN
            assert "<script>" not in text and "p<&>" not in text and "a &amp; b" in text
