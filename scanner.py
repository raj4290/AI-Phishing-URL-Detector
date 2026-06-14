import re

def scan_url(url):
    score = 0
    reasons = []

    # Check 1: URL length
    if len(url) > 50:
        score += 20
        reasons.append("Long URL detected")

    # Check 2: @ symbol
    if "@" in url:
        score += 30
        reasons.append("@ symbol detected")

    # Check 3: IP Address
    if re.search(r"\d+\.\d+\.\d+\.\d+", url):
        score += 25
        reasons.append("Contains IP address")

    # Check 4: URL Shorteners
    shorteners = ["bit.ly", "tinyurl.com", "goo.gl"]

    for s in shorteners:
        if s in url.lower():
            score += 20
            reasons.append("Uses URL shortener")

    # Check 5: Suspicious words
    suspicious_words = [
        "login",
        "verify",
        "secure",
        "bank",
        "update",
        "password"
    ]

    for word in suspicious_words:
        if word in url.lower():
            score += 10
            reasons.append(f"Contains suspicious word: {word}")

    return score, reasons


url = input("Enter URL: ")

score, reasons = scan_url(url)

if score >= 50:
    risk = "HIGH 🔴"
elif score >= 20:
    risk = "MEDIUM 🟡"
else:
    risk = "LOW 🟢"

print("\nRisk Score:", score)
print("Risk Level:", risk)

print("\nReasons:")
for reason in reasons:
    print("-", reason)