import re
from email.utils import parseaddr

URL_PATTERN = re.compile(r"""(?i)\b(?:https?://|www\.)[^\s<>"']+""")
URGENCY_TERMS = [
    "immediately", "urgent", "act now", "within 24 hours", "suspended",
    "blocked", "expire", "final warning", "verify now", "limited time"
]
SENSITIVE_TERMS = [
    "password", "one-time password", "otp", "pin", "credit card",
    "bank account", "login credentials", "social security"
]
PAYMENT_TERMS = ["gift card", "wire transfer", "crypto", "cryptocurrency", "payment overdue"]

def analyze_email(sender: str, subject: str, body: str) -> list[dict]:
    text = f"{subject}\n{body}".lower()
    findings = []

    if not body.strip() and subject.strip():
        findings.append({"title": "Subject-only submission", "severity": "Info",
                         "detail": "Only a subject was supplied; message-body indicators cannot be assessed."})

    urgency_hits = sorted({term for term in URGENCY_TERMS if term in text})
    if urgency_hits:
        findings.append({"title": "Urgency or pressure language", "severity": "Medium",
                         "detail": "Detected wording: " + ", ".join(urgency_hits) + ". Urgency can be used to pressure recipients."})

    sensitive_hits = sorted({term for term in SENSITIVE_TERMS if term in text})
    if sensitive_hits:
        findings.append({"title": "Request or mention of sensitive information", "severity": "High",
                         "detail": "Detected terms: " + ", ".join(sensitive_hits) + ". Verify through an independent trusted channel."})

    payment_hits = sorted({term for term in PAYMENT_TERMS if term in text})
    if payment_hits:
        findings.append({"title": "Unusual payment language", "severity": "Medium",
                         "detail": "Detected terms: " + ", ".join(payment_hits) + ". Unexpected payment requests deserve independent verification."})

    urls = URL_PATTERN.findall(body)
    if urls:
        findings.append({"title": "Links present in email", "severity": "Medium",
                         "detail": f"Found {len(urls)} URL-like link(s). Inspect each destination independently before clicking."})

    parsed_sender = parseaddr(sender)[1] if sender else ""
    if sender and (not parsed_sender or "@" not in parsed_sender):
        findings.append({"title": "Sender format could not be parsed", "severity": "Low",
                         "detail": "The supplied sender field does not look like a standard email address."})

    if re.search(r"(?i)\b(dear customer|dear user|valued customer)\b", text):
        findings.append({"title": "Generic greeting", "severity": "Low",
                         "detail": "A generic greeting was detected. This is common in bulk messages but is not proof of phishing."})

    if not findings:
        findings.append({"title": "No configured email indicators detected", "severity": "Info",
                         "detail": "The configured checks did not find their known patterns. This does not establish that the email is legitimate."})

    return findings
