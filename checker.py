import re
from urllib.parse import urlparse


def check_phishing_url(url):
    score = 0
    reasons = []

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    domain = parsed.netloc

    # 1. Check for IP address instead of domain name
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain):
        score += 3
        reasons.append("Uses an IP address instead of a domain name.")

    # 2. Check URL length
    if len(url) > 75:
        score += 1
        reasons.append("URL is unusually long (> 75 characters).")

    # 3. Check for '@' symbol (used to obscure actual destination)
    if "@" in url:
        score += 3
        reasons.append("Contains '@' symbol, which can redirect to a different site.")

    # 4. Check for excessive subdomains
    if domain.count(".") > 3:
        score += 2
        reasons.append("Contains multiple subdomains.")

    # 5. Check for suspicious keywords
    suspicious_words = ["login", "verify", "update", "secure", "account", "banking", "free", "win"]
    if any(word in url.lower() for word in suspicious_words):
        score += 1
        reasons.append("Contains common phishing keywords.")

    # 6. Check for HTTPS
    if parsed.scheme != "https":
        score += 1
        reasons.append("Does not use HTTPS encryption.")

    # Final verdict
    print(f"\nAnalyzing: {url}")
    print(f"Risk Score: {score}/11")

    if score >= 4:
        print("Result: HIGH RISK (Likely Phishing)")
    elif score >= 2:
        print("Result: SUSPICIOUS (Proceed with caution)")
    else:
        print("Result: LOW RISK (Looks safe)")

    if reasons:
        print("Flags triggered:")
        for reason in reasons:
            print(f" - {reason}")


if __name__ == "__main__":
    user_url = input("Enter a URL to check: ")
    check_phishing_url(user_url)
