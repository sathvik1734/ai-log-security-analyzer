from flask import Flask, request, jsonify
from flask_cors import CORS
from detector import detect_sensitive_data
from risk_engine import assign_risk
from ai_summary import generate_summary
import re
import os   # ✅ added

app = Flask(__name__)
CORS(app)

# 🔒 MASK FUNCTION
def mask_data(log_text):
    log_text = re.sub(r'password\s*=\s*\S+', 'password=******', log_text, flags=re.IGNORECASE)
    log_text = re.sub(r'api[_-]?key\s*=\s*\S+', 'api_key=******', log_text, flags=re.IGNORECASE)
    log_text = re.sub(r'[\w\.-]+@[\w\.-]+', 'email=****', log_text)
    return log_text

@app.route("/analyze", methods=["POST"])
def analyze():
    file = request.files.get("file")

    if not file:
        return jsonify({"error": "No file uploaded"}), 400

    log_text = file.read().decode("utf-8")

    # 🔥 NEW FEATURE
    masked = mask_data(log_text)

    findings = detect_sensitive_data(log_text)
    findings, score, level = assign_risk(findings)
    summary, insights = generate_summary(findings)

    return jsonify({
        "summary": summary,
        "findings": findings,
        "risk_score": score,
        "risk_level": level,
        "insights": insights,
        "masked_output": masked
    })

# ✅ DEPLOYMENT FIX
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))