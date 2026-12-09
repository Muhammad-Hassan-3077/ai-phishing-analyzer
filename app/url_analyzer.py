import ipaddress
import re
from urllib.parse import urlsplit, unquote

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "cutt.ly", "rb.gy", "shorturl.at"
}
SUSPICIOUS_WORDS = {
    "login", "verify", "secure", "account", "update", "wallet",
    "password", "signin", "confirm", "banking", "support"
}

def analyze_url(raw_url: str):
    value = raw_url.strip()
    if not value:
        return [], None
    if not re.match(r"(?i)^https?://", value):
        value = "https://" + value
    try:
        parsed = urlsplit(value)
        hostname = (parsed.hostname or "").rstrip(".").lower()
        if parsed.scheme not in ("http", "https") or not hostname or " " in hostname:
            return [], None
        # Accessing .port validates malformed port values.
        port = parsed.port
    except ValueError:
        return [], None

    findings = []
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        is_ip = True
    except ValueError:
        is_ip = False

    if is_ip:
        findings.append({"title": "IP address used as hostname", "severity": "Medium",
                         "detail": "The URL uses an IP address instead of a conventional domain name. This can be legitimate but deserves scrutiny."})

    if hostname in SHORTENERS:
        findings.append({"title": "URL shortening service", "severity": "Medium",
                         "detail": "The hostname belongs to a known URL-shortening service. The final destination is not checked by this tool."})

    if len(value) > 120:
        findings.append({"title": "Unusually long URL", "severity": "Low",
                         "detail": f"The URL contains {len(value)} characters. Long URLs can obscure meaningful parts of a destination."})

    if hostname.count(".") >= 4:
        findings.append({"title": "Many hostname labels", "severity": "Low",
                         "detail": "The hostname contains several dot-separated labels. Check the registered domain carefully."})

    if "xn--" in hostname:
        findings.append({"title": "Punycode hostname", "severity": "Medium",
                         "detail": "The hostname contains an internationalised-domain punycode label. Check for lookalike characters."})

    if "@" in parsed.netloc:
        findings.append({"title": "At-sign in URL authority", "severity": "High",
                         "detail": "An at-sign appears in the URL authority. User-info syntax can make the actual hostname misleading."})

    if port and port not in (80, 443):
        findings.append({"title": "Non-standard port", "severity": "Low",
                         "detail": f"The URL specifies port {port}. Non-standard ports are not automatically malicious."})

    decoded = unquote(value).lower()
    encoded_count = value.lower().count("%")
    if encoded_count >= 4:
        findings.append({"title": "Multiple percent-encoded characters", "severity": "Low",
                         "detail": "The URL contains multiple percent-encoded characters, which can make inspection harder."})

    word_hits = sorted(word for word in SUSPICIOUS_WORDS if word in decoded)
    if word_hits:
        findings.append({"title": "Sensitive-action wording in URL", "severity": "Low",
                         "detail": "Detected URL terms: " + ", ".join(word_hits) + ". These terms are contextual indicators, not proof of phishing."})

    if parsed.scheme == "http":
        findings.append({"title": "Unencrypted HTTP scheme", "severity": "Low",
                         "detail": "The URL uses HTTP rather than HTTPS. This does not by itself establish malicious intent."})

    if not findings:
        findings.append({"title": "No configured URL indicators detected", "severity": "Info",
                         "detail": "The configured checks did not find their known patterns. The destination has not been visited or reputation-checked."})

    details = {"hostname": hostname, "scheme": parsed.scheme, "path": parsed.path}
    return findings, details
