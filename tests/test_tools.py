from evals.common import load_urls, metrics
from sentinel import tools


def test_heuristic_baseline_gate():
    """CI quality gate on the bundled smoke set: fails the build if the deterministic layer regresses."""
    rows = load_urls("data/sample_urls.csv")
    y = [r["label"] for r in rows]
    pred = [int(tools.url_risk(r["url"])[0] >= 3) for r in rows]
    m = metrics(y, pred)
    assert m["recall"] >= 0.85, m
    assert m["fpr"] <= 0.10, m


def test_ioc_extraction_and_defang():
    iocs = tools.extract_iocs("see hxxp://evil[.]com/a.exe mail bob@corp.com 203.0.113.9 CVE-2024-3094")
    assert iocs["urls"] == ["http://evil.com/a.exe"]
    assert "203.0.113.9" in iocs["ips"] and "CVE-2024-3094" in iocs["cves"] and "corp.com" in iocs["email_domains"]
    assert tools.defang("http://evil.com/a") == "hxxp://evil[.]com/a"


def test_official_brand_domain_is_not_flagged_as_impersonation():
    assert not any(s["id"] == "brand_in_host" for s in tools.url_signals("https://www.paypal.com/signin"))
    assert any(s["id"] == "brand_in_host" for s in tools.url_signals("http://paypa1-login.xyz/"))
