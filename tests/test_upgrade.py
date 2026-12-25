"""Registry access, hidden packages and message text. The choice of a tag is checked in verify/."""

import httpx
import pytest

from cve_agent import core, lookups, pipeline, scanner, store, upgrade
from cve_agent.pipeline import AdviceError, Image
from cve_agent.telegram import messages


def registry(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_list_tags_logs_in_anonymously_and_follows_pages():
    asked = []

    def handle(request):
        asked.append(str(request.url))
        if request.url.host == "auth.example":
            assert request.url.params["scope"] == "repository:library/python:pull"
            return httpx.Response(200, json={"token": "t"})
        if request.headers.get("authorization") != "Bearer t":
            challenge = 'Bearer realm="https://auth.example/token",service="registry"'
            return httpx.Response(401, headers={"www-authenticate": challenge})
        if "last" in request.url.params:
            return httpx.Response(200, json={"tags": ["b"]})
        link = '</v2/library/python/tags/list?last=a>; rel="next"'
        return httpx.Response(200, json={"tags": ["a"]}, headers={"link": link})

    assert lookups.list_tags("python", registry(handle)) == ["a", "b"]
    assert asked[0].startswith("https://registry-1.docker.io/v2/library/python/tags/list")


@pytest.mark.parametrize(
    "repository,url",
    [
        ("grafana/loki", "https://registry-1.docker.io/v2/grafana/loki/"),
        ("ghcr.io/a/b", "https://ghcr.io/v2/a/b/"),
        ("reg.example:5000/a", "https://reg.example:5000/v2/a/"),
    ],
)
def test_list_tags_finds_the_registry(repository, url):
    def handle(request):
        assert str(request.url).startswith(url)
        return httpx.Response(200, json={"tags": None})

    assert lookups.list_tags(repository, registry(handle)) == []


@pytest.mark.parametrize(
    "reply",
    [
        httpx.Response(404),
        httpx.Response(200, text="<html>"),
        httpx.Response(200, json=[]),
        httpx.Response(401, headers={"www-authenticate": 'Basic realm="x"'}),
        httpx.Response(200, json={"tags": []}, headers={"link": '<https://other.example/x>; rel="next"'}),
    ],
)
def test_registry_trouble_is_an_advice_error(reply):
    with pytest.raises(AdviceError):
        lookups.list_tags("python", registry(lambda request: reply))


@pytest.mark.parametrize(
    "tag,tags,newer,leaner",
    [
        (
            "3.12",
            ["3.13", "3.14", "3.14.1", "3.15-rc", "3.12-slim", "3.12-alpine"],
            ["3.13", "3.14"],
            ["3.12-slim", "3.12-alpine"],
        ),
        ("3.12-bookworm", ["3.13", "3.13-bookworm", "3.12-slim-bookworm"], ["3.13-bookworm"], ["3.12-slim-bookworm"]),
        ("16.2-alpine", ["16.10-alpine", "16.3-alpine", "17.0-alpine", "16.4"], ["16.3-alpine", "16.10-alpine"], []),
        ("16", ["17", "18"], [], []),
        ("latest", ["1.0"], [], []),
    ],
)
def test_candidate_tags(tag, tags, newer, leaner):
    assert (upgrade.newer_tags(tag, tags), upgrade.leaner_tags(tag, tags)) == (newer, leaner)


def test_hidden_packages_are_separated_not_lost():
    vulns = [
        {"VulnerabilityID": "CVE-2026-0001", "PkgName": p, "Severity": "CRITICAL"} for p in ("a", "linux-libc-dev")
    ]
    result = {"Target": "t", "Class": "os-pkgs", "Vulnerabilities": vulns}
    scan = scanner.parse({"Metadata": {}, "Results": [result]}, frozenset({"linux-libc-dev"}))
    assert [f.pkg_name for f in scan.findings] == ["a"]
    assert scan.hidden == {"CVE-2026-0001|linux-libc-dev|"}


def test_watchlist_edit_keeps_hide_packages(tmp_path):
    path = tmp_path / "w.yaml"
    path.write_text("platform: x\nhide_packages:\n  - p\nimages:\n  - name: 'a:1'\n")
    store.add_image(path, Image("b:1"))
    assert store.load_watchlist(path).hide == {"p"} and len(store.load_watchlist(path).images) == 2
    path.write_text("platform: x\nhide_packages: p\nimages:\n  - name: 'a:1'\n")
    with pytest.raises(store.ConfigError):
        store.load_watchlist(path)


def test_state_from_the_first_version_still_works():
    """Records written before this version have no lean_tag."""
    old = {
        "installed_version": "1",
        "fixed_version": None,
        "recommended_tag": None,
        "in_kev": False,
        "notified_at": "T",
    }
    state = {
        "schema_version": 1,
        "images": {"a:1": {"digest": "d1", "last_scanned_at": "T", "findings": {"CVE-2026-0001|p|": old}}},
    }
    sent, saved = [], []
    fx = pipeline.Effects(
        scan=lambda name: core.ScanResult((core.Finding("CVE-2026-0001", "p", installed_version="1"),), "d1"),
        fetch_kev=frozenset,
        send=sent.append,
        save=lambda s: saved.append(s),
        now=lambda: "T",
        advise=lambda *a: upgrade.Advice({}, core.Lean("a:1-slim", 0)),
    )
    assert pipeline.run([Image("a:1")], state, fx).ok
    assert len(sent) == 1 and "a:1-slim" in sent[0]
    assert saved[-1]["images"]["a:1"]["lean_tag"] == "a:1-slim"


def test_resolved_message_names_the_cves():
    plan = core.ImagePlan(baseline=False, resolved={f"CVE-2026-{i:04}": ["k"] for i in range(400)})
    out = messages.render_image(Image("a:1", "x<y"), core.ScanResult(()), plan)
    assert sum(len(m.resolved) for m in out) == 400
    assert all(len(m.text) <= messages.MAX_LEN and "x&lt;y" in m.text for m in out)
