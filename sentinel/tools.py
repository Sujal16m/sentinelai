"""Deterministic tools. No LLM here on purpose: regexes and rules are cheaper, faster and auditable.

SAFETY: SentinelAI never fetches, opens or detonates a URL/file. It only parses strings
and (optionally) asks a reputation service about them.
"""
import re
from urllib.parse import urlparse

from . import config

# ---------------------------------------------------------------- IOC extraction
URL_RE = re.compile(r"(?i)\b(?:https?|hxxps?)://[^\s<>\"'\])]+")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})")
HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)


def refang(text: str) -> str:
    return (text.replace("hxxp", "http").replace("hXXp", "http")
                .replace("[.]", ".").replace("(.)", ".").replace("[:]", ":"))


def defang(s: str) -> str:
    return re.sub(r"(?i)http", "hxxp", s).replace(".", "[.]")


def defang_text(text: str) -> str:
    return URL_RE.sub(lambda m: defang(m.group(0)), text)


def _uniq(seq):
    return list(dict.fromkeys(seq))


def extract_iocs(text: str) -> dict:
    t = refang(text)
    urls = _uniq(u.rstrip(".,;:!?") for u in URL_RE.findall(t))
    domains = []
    for u in urls:
        try:
            if urlparse(u).hostname:
                domains.append(urlparse(u).hostname.lower())
        except ValueError:
            pass
    emails = _uniq(EMAIL_RE.findall(t))  # captured group = domain
    domains += [d.lower() for d in emails]
    return {
        "urls": urls,
        "domains": _uniq(domains),
        "ips": _uniq(IPV4_RE.findall(t)),
        "email_domains": [d.lower() for d in emails],
        "hashes": _uniq(HASH_RE.findall(t)),
        "cves": _uniq(c.upper() for c in CVE_RE.findall(t)),
    }


# ---------------------------------------------------------------- URL heuristics
SUSPICIOUS_TLDS = {"zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "icu", "buzz",
                   "cfd", "sbs", "work", "support", "rest", "country", "loan", "men", "monster"}
EXEC_EXT = (".exe", ".scr", ".apk", ".js", ".vbs", ".msi", ".bat", ".ps1", ".jar", ".iso", ".lnk", ".hta", ".dll", ".sh")
KEYWORDS = ["login", "signin", "sign-in", "verify", "verification", "secure", "account", "update", "confirm",
            "banking", "wallet", "password", "webscr", "invoice", "suspend", "unlock", "recover", "billing", "authenticate"]
BRANDS = {
    "paypal": {"paypal.com", "paypal.me"},
    "microsoft": {"microsoft.com", "microsoftonline.com", "live.com", "office.com", "office365.com"},
    "google": {"google.com", "gmail.com", "googleapis.com", "youtube.com", "google.co.in"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazonaws.com"},
    "netflix": {"netflix.com"}, "facebook": {"facebook.com", "fb.com"}, "instagram": {"instagram.com"},
    "dhl": {"dhl.com", "dhl.de"}, "fedex": {"fedex.com"}, "linkedin": {"linkedin.com"},
    "dropbox": {"dropbox.com"}, "docusign": {"docusign.com", "docusign.net"}, "whatsapp": {"whatsapp.com", "whatsapp.net"},
    "paytm": {"paytm.com"}, "sbi": {"sbi.co.in", "onlinesbi.sbi", "onlinesbi.com"},
    "hdfc": {"hdfcbank.com", "hdfc.com", "hdfclife.com"}, "icici": {"icicibank.com", "icici.com", "icicibank.co.in"},
    "chase": {"chase.com"}, "wellsfargo": {"wellsfargo.com"}, "bankofamerica": {"bankofamerica.com"},
}
_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s"})
_SLD = {"co", "com", "org", "net", "gov", "ac", "edu"}


def registered_domain(host: str) -> str:
    labels = host.split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _SLD:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def url_signals(url: str) -> list:
    """Return [{'id','weight','desc'}] for every suspicious feature found in the URL string."""
    sig = []

    def add(i, w, d):
        sig.append({"id": i, "weight": w, "desc": d})

    try:
        p = urlparse(url)
        host = (p.hostname or "").lower()
        port = p.port
    except ValueError:
        return [{"id": "malformed", "weight": 1.0, "desc": "URL is malformed"}]
    path_q = (p.path or "") + ("?" + p.query if p.query else "")
    lower_pq = path_q.lower()

    if IPV4_RE.fullmatch(host):
        add("ip_host", 3, "uses a raw IP address instead of a domain name")
    if host.startswith("xn--") or ".xn--" in host:
        add("punycode", 2, "host uses punycode (possible homograph/lookalike domain)")
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in SUSPICIOUS_TLDS:
        add("risky_tld", 1.5, f"uses a TLD frequently abused for phishing (.{tld})")
    if "@" in p.netloc:
        add("userinfo", 2, "contains '@' in the authority part (hides the real destination host)")
    if host.count(".") >= 4:
        add("many_subdomains", 1, "has an unusually deep subdomain chain")
    if host.count("-") >= 2:
        add("hyphens", 1, "host contains multiple hyphens")
    if len(url) > 100:
        add("long_url", 1, f"URL is very long ({len(url)} chars)")
    if p.scheme == "http":
        add("no_tls", 1, "uses plain HTTP instead of HTTPS")
    if port not in (None, 80, 443):
        add("odd_port", 1, f"uses non-standard port {port}")
    digits = sum(c.isdigit() for c in host)
    if host and not IPV4_RE.fullmatch(host) and digits / max(len(host), 1) > 0.3:
        add("digit_heavy", 1, "host name is digit-heavy")
    if lower_pq.split("?")[0].endswith(EXEC_EXT):
        add("exec_ext", 2, "path points to an executable/script file type")

    kws = [k for k in KEYWORDS if k in host or k in lower_pq]
    if kws:
        add("keywords", 2 if len(kws) >= 2 else 1, f"contains credential/urgency keywords ({', '.join(kws[:4])})")

    if host and not IPV4_RE.fullmatch(host):
        reg = registered_domain(host)
        tokens = re.split(r"[.\-]", host.translate(_LEET))
        for brand, official in BRANDS.items():
            if reg in official:
                continue
            if any(t == brand or t.startswith(brand) for t in tokens):
                add("brand_in_host", 3, f"impersonates brand '{brand}' but registered domain is {reg}")
                break
            if brand in lower_pq.replace("-", ""):
                add("brand_in_path", 2, f"mentions brand '{brand}' in the path of an unrelated domain ({reg})")
                break
    return sig


def url_risk(url: str):
    sig = url_signals(url)
    return sum(s["weight"] for s in sig), sig


_TEXT_PATTERNS = {
    "urgency": r"\b(urgent(ly)?|immediately|within \d+ (hours|days)|act now|final notice|expires? (today|soon))\b",
    "account_threat": r"\b(account|access|card)\b.{0,40}\b(suspended|locked|closed|disabled|limited|compromised)\b",
    "credential_request": r"\b(verify|confirm|update|re-?enter)\b.{0,30}\b(password|account|identity|credentials|details|payment)\b",
    "unusual_activity": r"\bunusual (sign-?in|activity|login)\b",
    "money_lure": r"\b(gift card|wire transfer|overdue|refund|prize|lottery|invoice attached)\b",
    "attachment_lure": r"\b(download|open)\b.{0,30}\battach(ed|ment)\b",
}


def text_signals(text: str):
    hits = [n for n, rx in _TEXT_PATTERNS.items() if re.search(rx, text, re.I | re.S)]
    score = min(2.0, 0.5 * len(hits))
    sig = []
    if hits:
        sig.append({"id": "social_engineering", "weight": score,
                    "desc": f"message uses social-engineering language ({', '.join(hits)})"})
    return score, sig


# ---------------------------------------------------------------- optional threat intel
def urlhaus_lookup(url: str):
    """Ask abuse.ch URLhaus about a URL (needs a free Auth-Key). Returns {'hit': bool, 'text': str} or None.
    NOTE: this sends the URL to a third party. Do not use it for confidential internal URLs."""
    if not config.URLHAUS_AUTH_KEY:
        return None
    try:
        import requests
        r = requests.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": url},
                          headers={"Auth-Key": config.URLHAUS_AUTH_KEY}, timeout=8)
        j = r.json()
    except Exception:  # noqa: BLE001
        return None
    if j.get("query_status") == "ok":
        return {"hit": True, "text": f"URLhaus lists this URL as '{j.get('url_status')}' (threat: {j.get('threat')}, tags: {j.get('tags')})"}
    if j.get("query_status") == "no_results":
        return {"hit": False, "text": "URLhaus has no record of this URL"}
    return None
