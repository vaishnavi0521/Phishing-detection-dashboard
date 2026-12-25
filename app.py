from datetime import datetime
import sqlite3
from email_analyzer import analyze_email
from flask import Flask, render_template, request
from url_analyzer import analyze_url

app = Flask(__name__)
DB_NAME = "scans.db"


def init_db():
  conn = sqlite3.connect(DB_NAME)
  conn.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_type TEXT NOT NULL,
            content TEXT NOT NULL,
            score INTEGER NOT NULL,
            verdict TEXT NOT NULL,
            timestamp TEXT NOT NULL
        )
    """)
  conn.commit()
  conn.close()


def save_scan(scan_type: str, content: str, score: int, verdict: str):
  conn = sqlite3.connect(DB_NAME)
  timestamp = datetime.now().strftime("%Y-%m-%d %H:%M")
  snippet = content[:100] + ("..." if len(content) > 100 else "")
  conn.execute(
      "INSERT INTO scan_history (scan_type, content, score, verdict, timestamp)"
      " VALUES (?, ?, ?, ?, ?)",
      (scan_type, snippet, score, verdict, timestamp),
  )
  conn.commit()
  conn.close()


def get_stats_and_history():
  conn = sqlite3.connect(DB_NAME)
  conn.row_factory = sqlite3.Row
  rows = conn.execute(
      "SELECT * FROM scan_history ORDER BY id DESC LIMIT 10"
  ).fetchall()

  stats = {
      "total": conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0],
      "safe": conn.execute(
          "SELECT COUNT(*) FROM scan_history WHERE verdict = 'Safe'"
      ).fetchone()[0],
      "suspicious": conn.execute(
          "SELECT COUNT(*) FROM scan_history WHERE verdict = 'Suspicious'"
      ).fetchone()[0],
      "phishing": conn.execute(
          "SELECT COUNT(*) FROM scan_history WHERE verdict = 'Phishing'"
      ).fetchone()[0],
  }
  conn.close()
  return stats, rows


@app.route("/", methods=["GET", "POST"])
def index():
  url_result = None
  email_result = None

  if request.method == "POST":
    mode = request.form.get("mode")

    if mode == "url":
      user_url = request.form.get("url", "").strip()
      if user_url:
        url_result = analyze_url(user_url)
        save_scan("URL", user_url, url_result["score"], url_result["verdict"])

    elif mode == "email":
      user_email = request.form.get("email_text", "").strip()
      if user_email:
        email_result = analyze_email(user_email)
        save_scan(
            "Email", user_email, email_result["score"], email_result["verdict"]
        )

  stats, history = get_stats_and_history()
  return render_template(
      "index.html",
      url_result=url_result,
      email_result=email_result,
      stats=stats,
      history=history,
  )


if __name__ == "__main__":
  init_db()
  app.run(debug=True)