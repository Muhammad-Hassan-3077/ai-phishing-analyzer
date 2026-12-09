WEIGHTS = {"Critical": 35, "High": 22, "Medium": 12, "Low": 5, "Info": 0}

def assess_risk(findings: list[dict]) -> dict:
    score = min(100, sum(WEIGHTS.get(item.get("severity", "Info"), 0) for item in findings))
    if any(item.get("severity") == "Critical" for item in findings) or score >= 75:
        level = "Critical"
    elif score >= 50:
        level = "High"
    elif score >= 25:
        level = "Medium"
    else:
        level = "Low"

    recommendations = [
        "Do not click links or open attachments until independently verified.",
        "Verify unexpected requests using a known official website, phone number, or trusted contact.",
        "Never provide passwords, one-time codes, or payment details in response to an unsolicited message."
    ]
    if level in ("High", "Critical"):
        recommendations.insert(0, "Treat this item as high priority for manual security review.")
    return {
        "score": score,
        "level": level,
        "recommendations": recommendations,
        "disclaimer": "Heuristic indicator score, not a probability of compromise or a confirmed verdict."
    }
