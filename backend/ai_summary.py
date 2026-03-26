def generate_summary(findings):
    if not findings:
        return "No security risks detected.", []

    types = [f["type"] for f in findings]

    summary = "Log contains "

    if "password" in types:
        summary += "password exposure, "
    if "api_key" in types:
        summary += "API key leakage, "
    if "email" in types:
        summary += "email data, "

    summary += "which may pose security risks."

    insights = []

    if "password" in types:
        insights.append("Sensitive passwords exposed")
    if "api_key" in types:
        insights.append("API keys detected in logs")
    if "email" in types:
        insights.append("User email information found")

    return summary, insights