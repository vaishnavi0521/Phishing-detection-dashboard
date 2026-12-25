import re
from url_analyzer import analyze_url


def analyze_email(email_text: str) -> dict:
  score = 0
  reasons = []
  text_lower = email_text.lower()

  # Rule 1: Check for urgency / threat keywords
  urgency_words = [
      "urgent",
      "immediately",
      "account suspended",
      "verify your account",
      "action required",
      "click here",
      "password expired",
      "unauthorized",
      "limited time",
      "claim your prize",
      "bank account",
  ]
  found_urgency = [word for word in urgency_words if word in text_lower]
  if found_urgency:
    score += min(35, len(found_urgency) * 12)
    reasons.append(
        f"Uses urgency/scare tactics: {', '.join(found_urgency)}."
    )

  # Rule 2: Check for mismatched From vs. Reply-To domains (if headers are pasted)
  from_match = re.search(r"^from:.*@([\w.-]+)", email_text, re.IGNORECASE | re.MULTILINE)
  reply_match = re.search(r"^reply-to:.*@([\w.-]+)", email_text, re.IGNORECASE | re.MULTILINE)
  if from_match and reply_match:
    from_domain = from_match.group(1).lower()
    reply_domain = reply_match.group(1).lower()
    if from_domain != reply_domain:
      score += 30
      reasons.append(
          f"Mismatch between From domain ({from_domain}) and Reply-To domain ({reply_domain})."
      )

  # Rule 3: Extract and scan any URLs inside the email
  url_pattern = r"https?://[^\s<>\"']+"
  found_urls = re.findall(url_pattern, email_text)
  flagged_urls = []

  for link in found_urls:
    result = analyze_url(link)
    if result["verdict"] != "Safe":
      flagged_urls.append(f"{link} ({result['verdict']}, {result['score']}/100)")
      score += min(35, result["score"] // 2)

  if flagged_urls:
    reasons.append(f"Contains suspicious link(s): {', '.join(flagged_urls)}")

  # Cap score at 100
  score = min(score, 100)

  if score >= 60:
    verdict = "Phishing"
  elif score >= 30:
    verdict = "Suspicious"
  else:
    verdict = "Safe"

  return {
      "score": score,
      "verdict": verdict,
      "reasons": reasons,
      "urls_found": len(found_urls),
  }


if __name__ == "__main__":
  print("Paste your email text below. Type 'END' on a new line when finished:")
  lines = []
  while True:
    line = input()
    if line.strip().upper() == "END":
      break
    lines.append(line)

  raw_email = "\n".join(lines)
  result = analyze_email(raw_email)

  print("\n--- Email Scan Result ---")
  print(f"Score:      {result['score']}/100")
  print(f"Verdict:    {result['verdict']}")
  print(f"URLs Found: {result['urls_found']}")
  if result["reasons"]:
    print("Reasons:")
    for r in result["reasons"]:
      print(f"  - {r}")
  else:
    print("Reasons: No obvious phishing indicators detected.")