import re
from urllib.parse import urlparse


def analyze_url(url: str) -> dict:
  score = 0
  reasons = []

  # Ensure URL has a scheme so urlparse works properly
  if not url.startswith(("http://", "https://")):
    url = "http://" + url

  parsed = urlparse(url)
  domain = parsed.netloc.lower()
  path = parsed.path.lower()
  full_url = url.lower()

  # Rule 1: Check for HTTPS
  if parsed.scheme != "https":
    score += 15
    reasons.append("Does not use HTTPS (unencrypted connection).")

  # Rule 2: IP address used instead of domain name
  ip_pattern = r"^\d{1,3}(\.\d{1,3}){3}(:\d+)?$"
  if re.match(ip_pattern, domain):
    score += 35
    reasons.append(
        "Uses a raw IP address instead of a legitimate domain name."
    )

  # Rule 3: Unusually long URL
  if len(full_url) > 75:
    score += 15
    reasons.append("URL is unusually long (often used to hide real domains).")

  # Rule 4: '@' symbol in URL (used to trick browsers/users)
  if "@" in full_url:
    score += 30
    reasons.append("Contains '@' symbol, which can obscure the true destination.")

  # Rule 5: Excessive subdomains (too many dots)
  if domain.count(".") > 3:
    score += 15
    reasons.append("Too many subdomains/dots in the domain name.")

  # Rule 6: Excessive hyphens in domain
  if domain.count("-") > 2:
    score += 10
    reasons.append("Excessive hyphens in the domain name.")

  # Rule 7: Suspicious phishing keywords
  keywords = [
      "login",
      "verify",
      "update",
      "secure",
      "account",
      "banking",
      "confirm",
      "password",
      "free",
      "claim",
  ]
  found_keywords = [kw for kw in keywords if kw in domain or kw in path]
  if found_keywords:
    score += min(25, len(found_keywords) * 10)
    reasons.append(
        f"Contains suspicious keywords: {', '.join(found_keywords)}."
    )

  # Cap score at 100
  score = min(score, 100)

  # Determine verdict
  if score >= 60:
    verdict = "Phishing"
  elif score >= 30:
    verdict = "Suspicious"
  else:
    verdict = "Safe"

  return {"url": url, "score": score, "verdict": verdict, "reasons": reasons}


if __name__ == "__main__":
  test_url = input("Enter a URL to analyze: ").strip()
  result = analyze_url(test_url)

  print("\n--- Scan Result ---")
  print(f"URL:     {result['url']}")
  print(f"Score:   {result['score']}/100")
  print(f"Verdict: {result['verdict']}")
  if result["reasons"]:
    print("Reasons:")
    for r in result["reasons"]:
      print(f"  - {r}")
  else:
    print("Reasons: No obvious red flags detected.")