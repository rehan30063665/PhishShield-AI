
from flask import Flask, render_template, request
from scanner import scan_url, scan_message
from werkzeug.utils import secure_filename
import magic
import os
from history_db import init_db, save_scan, get_history, get_stats
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024
init_db()

DANGEROUS_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".ps1",
    ".vbs", ".scr", ".msi", ".hta"
}

SUSPICIOUS_KEYWORDS = [
    b"powershell",
    b"encodedcommand",
    b"cmd.exe",
    b"wscript",
    b"eval(",
    b"base64",
    b"subprocess",
    b"os.system"
]

def scan_file(filename, data):
    risk = 0
    reasons = []

    safe_name = secure_filename(filename)
    extension = os.path.splitext(safe_name)[1].lower()

    file_type = magic.from_buffer(data[:2048], mime=True)

    reasons.append("Filename: " + safe_name)
    reasons.append("Detected type: " + file_type)

    if extension in DANGEROUS_EXTENSIONS:
        risk += 40
        reasons.append("Executable or script file extension detected")

    content = data.lower()

    found = [word.decode() for word in SUSPICIOUS_KEYWORDS
             if word in content]

    if found:
        risk += min(len(found) * 15, 45)
        reasons.append("Suspicious indicators: " + ", ".join(found))

    if file_type in ["application/x-dosexec",
                     "application/x-executable"]:
        risk += 30
        reasons.append("Executable file format detected")

    risk = min(risk, 100)

    if risk >= 60:
        status = "Dangerous"
    elif risk >= 25:
        status = "Suspicious"
    else:
        status = "Low Risk"

    reasons.append(
        "Heuristic scan only. This is not antivirus or malware proof."
    )

    return {
        "status": status,
        "risk": risk,
        "reasons": reasons
    }


@app.route("/", methods=["GET", "POST"])
def home():
    result = None
    scanned_url = ""

    if request.method == "POST":
        scan_type = request.form.get("scan_type")

        if scan_type == "url":
            scanned_url = request.form.get("url", "").strip()

            if scanned_url:
                result = scan_url(scanned_url)
            else:
                result = {
                    "status": "Invalid URL",
                    "risk": 0,
                    "reasons": ["Please enter a URL"]
                }
        elif scan_type == "message":
            message = request.form.get("message", "").strip()
            result = scan_message(message)
        elif scan_type == "file":
            uploaded_file = request.files.get("file")

            if uploaded_file and uploaded_file.filename:
                data = uploaded_file.read()

                if data:
                    result = scan_file(
                        uploaded_file.filename, data
                    )
                else:
                    result = {
                        "status": "Empty File",
                        "risk": 0,
                        "reasons": ["Uploaded file is empty"]
                    }
            else:
                result = {
                    "status": "No File Selected",
                    "risk": 0,
                    "reasons": ["Please select a file"]
                }
    if result:
        save_scan(scan_type, result)
    return render_template(
        "index.html",
        result=result,
        scanned_url=scanned_url
    )

@app.route("/dashboard")
def dashboard():
    stats = get_stats()
    scans = get_history()

    risk_count = stats["suspicious"] + stats["dangerous"]

    risk_percentage = (
        round((risk_count / stats["total"]) * 100)
        if stats["total"] > 0 else 0
    )

    return render_template(
        "dashboard.html",
        stats=stats,
        scans=scans[:5],
        risk_percentage=risk_percentage
    )
@app.route("/history")
def history():
    scans = get_history()
    return render_template("history.html", scans=scans)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
