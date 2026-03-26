def assign_risk(findings):
    risk_map = {
        "password": "critical",
        "api_key": "high",
        "email": "low"
    }

    score_map = {
        "critical": 5,
        "high": 3,
        "low": 1
    }

    total_score = 0

    for f in findings:
        risk = risk_map.get(f["type"], "low")
        f["risk"] = risk
        total_score += score_map[risk]

    if total_score >= 10:
        level = "high"
    elif total_score >= 5:
        level = "medium"
    else:
        level = "low"

    return findings, total_score, level