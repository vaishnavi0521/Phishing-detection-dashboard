# Phishing URL & Email Detection Dashboard

A lightweight Flask and Python web application that detects phishing attempts in URLs and email text/headers using rule-based security heuristics, stores scan history in SQLite, and displays live summary metrics.

## Features
- **URL Analyzer:** Flags unencrypted HTTP, raw IP domains, long URLs, `@` symbol tricks, excessive subdomains/hyphens, and suspicious keywords.
- **Email Analyzer:** Detects urgency/scare tactics, mismatched `From` vs. `Reply-To` domains, and automatically extracts and scans embedded URLs.
- **Web Dashboard & History:** Color-coded verdicts (`Safe`, `Suspicious`, `Phishing`), summary counters, and a recent scan history table backed by SQLite.

## How to Run
```bash
pip install -r requirements.txt
python app.py
```
## Screenshots
<img width="1920" height="1080" alt="Screenshot 2026-12-25 190835" src="https://github.com/user-attachments/assets/cc0a6c9d-2b20-46c7-8c1d-272333720f31" />
