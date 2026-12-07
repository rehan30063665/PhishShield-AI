

from urllib.parse import urlparse
import ipaddress

def scan_url(url):
    url = url.strip()

    if not url:
        return {
            "status": "Invalid URL",
            "risk": 0,
            "reasons": ["Please enter a URL"]
        }

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)
    domain = parsed.hostname

    if not domain:
        return {
            "status": "Invalid URL",
            "risk": 0,
            "reasons": ["Please enter a valid URL"]
        }

    domain = domain.lower()
    reasons = []
    risk = 0

    # HTTPS check
    if parsed.scheme == "http":
        reasons.append("Website does not use HTTPS")
        risk += 20

    # Suspicious keywords
    keywords = ["login", "verify", "account", "password",
                "banking", "update", "secure"]

    found = [word for word in keywords if word in url.lower()]

    if found:
        reasons.append("Suspicious keywords found: " + ", ".join(found))
        risk += 20

    # IP address check
    try:
        ipaddress.ip_address(domain)
        reasons.append("Website uses an IP address instead of a domain name")
        risk += 30
    except ValueError:
        pass

    # URL shortener check
    shorteners = ["bit.ly", "tinyurl.com", "t.co",
                  "is.gd", "cutt.ly", "shorturl.at"]

    if domain in shorteners:
        reasons.append("URL uses a shortening service")
        risk += 25

    # Unusual URL checks
    if "@" in url:
        reasons.append("URL contains an unusual @ symbol")
        risk += 20

    if len(url) > 100:
        reasons.append("URL is unusually long")
        risk += 10

    if domain.count("-") >= 2:
        reasons.append("Domain contains multiple hyphens")
        risk += 15

    risk = min(risk, 100)

    if risk >= 60:
        status = "Suspicious"
    else:
        status = "Needs Further Verification"

    if not reasons:
        reasons.append("No basic warning signs detected")

    return {
        "status": status,
        "risk": risk,
        "reasons": reasons
    }

def scan_message(message):
    message = message.strip().lower()

    if not message:
        return {
            "status": "Invalid Message",
            "risk": 0,
            "reasons": ["Please enter an email or SMS message"]
        }

    risk = 0
    reasons = []

    phishing_words = [
        "verify your account",
        "urgent",
        "password",
        "bank account",
        "click here",
        "otp",
        "suspended",
        "won a prize",
        "claim now",
        "update your account"
    ]

    found = [word for word in phishing_words if word in message]

    if found:
        risk += min(len(found) * 15, 45)
        reasons.append("Suspicious words: " + ", ".join(found))

    if "http://" in message or "https://" in message or "www." in message:
        risk += 25
        reasons.append("Message contains a link")

    urgent_words = ["immediately", "right now", "act fast", "limited time"]

    urgent_found = [word for word in urgent_words if word in message]

    if urgent_found:
        risk += 20
        reasons.append("Urgent language detected")

    risk = min(risk, 100)

    if risk >= 60:
        status = "Dangerous"
    elif risk >= 25:
        status = "Suspicious"
    else:
        status = "Low Risk"

    if not reasons:
        reasons.append("No basic phishing warning signs detected")

    reasons.append("Heuristic scan only. This does not guarantee safety.")

    return {
        "status": status,
        "risk": risk,
        "reasons": reasons
    }
