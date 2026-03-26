import re

def detect_sensitive_data(log_text):
    findings = []

    patterns = {
        "email": r"[\w\.-]+@[\w\.-]+",
        "password": r"password\s*=\s*\S+",
        "api_key": r"api[_-]?key\s*=\s*\S+"
    }

    lines = log_text.split("\n")

    for i, line in enumerate(lines, start=1):
        for key, pattern in patterns.items():
            matches = re.findall(pattern, line, re.IGNORECASE)
            for match in matches:
                findings.append({
                    "type": key,
                    "value": match,
                    "line": i
                })

    return findings