"""External lookups. Registry tag lookup joins here in Phase 2."""

import httpx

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
