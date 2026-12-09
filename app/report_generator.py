from datetime import datetime, timezone

def build_report(record: dict) -> bytes:
    lines = [
        "PHISHGUARD AI — SECURITY ANALYSIS REPORT",
        "=" * 48,
        f"Generated (UTC): {datetime.now(timezone.utc).isoformat()}",
        f"Analysis type: {record.get('type', 'Unknown')}",
        f"Heuristic risk score: {record.get('score', 0)}/100",
        f"Risk classification: {record.get('level', 'Unknown')}",
        "",
        "SUBMITTED CONTENT (TRUNCATED)",
        "-" * 30,
        record.get("input", "")[:1500],
        "",
        "DETECTION EVIDENCE",
        "-" * 30,
    ]
    for finding in record.get("findings", []):
        lines.append(f"[{finding.get('severity')}] {finding.get('title')}: {finding.get('detail')}")
    lines += ["", "RECOMMENDATIONS", "-" * 30]
    for item in record.get("recommendations", []):
        lines.append(f"- {item}")
    lines += [
        "",
        "AI EXPLANATION",
        "-" * 30,
        record.get("ai_explanation", ""),
        "",
        "DISCLAIMER",
        "This report contains heuristic indicators and optional AI-generated interpretation. "
        "It is not a confirmed malware verdict or a probability of compromise. "
        "No submitted URL was opened by this application."
    ]
    return "\n".join(lines).encode("utf-8")
