"""External lookups: CISA KEV and registry tags."""

import re
from urllib.parse import urljoin, urlsplit

import httpx

from cve_agent.pipeline import AdviceError

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def fetch_kev() -> frozenset[str] | None:
    """Return the CVE ids in CISA KEV, or None when the catalog cannot be read."""
    try:
        response = httpx.get(KEV_URL, timeout=30, follow_redirects=True)
        response.raise_for_status()
        ids = frozenset(item["cveID"] for item in response.json()["vulnerabilities"])
    except httpx.HTTPError, ValueError, KeyError, TypeError:
        return None
    return ids or None


def list_tags(repository: str, client: httpx.Client | None = None) -> list[str]:
    """All tags of a public repository, through the standard registry API. Raises AdviceError."""
    host, _, path = repository.partition("/")
    if not path or not ("." in host or ":" in host):
        host, path = "registry-1.docker.io", repository if path else f"library/{repository}"
    url = f"https://{host}/v2/{path}/tags/list?n=1000"
    tags: list[str] = []
    headers = {}
    try:
        with client or httpx.Client(timeout=30, follow_redirects=True) as http:
            for _ in range(100):
                response = http.get(url, headers=headers)
                if response.status_code == 401 and not headers:
                    headers = {"Authorization": f"Bearer {_anonymous_token(http, response, path)}"}
                    response = http.get(url, headers=headers)
                response.raise_for_status()
                tags += response.json().get("tags") or []
                following = response.links.get("next", {}).get("url")
                if not following:
                    return tags
                url = urljoin(url, following)
                if urlsplit(url).netloc != host:
                    raise ValueError("next page is on another host")
        raise ValueError("too many pages")
    except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise AdviceError(f"cannot list tags of {repository}: {type(exc).__name__}: {exc}"[:300]) from exc


def _anonymous_token(http: httpx.Client, response: httpx.Response, path: str) -> str:
    fields = dict(re.findall(r'(\w+)="([^"]*)"', response.headers.get("www-authenticate", "")))
    if not fields.get("realm", "").startswith("https://"):
        raise ValueError("registry needs a login")
    params = {"scope": f"repository:{path}:pull"} | ({"service": fields["service"]} if "service" in fields else {})
    reply = http.get(fields["realm"], params=params)
    reply.raise_for_status()
    body = reply.json()
    return body.get("token") or body["access_token"]
