"""
Bilərəkdən zəif yazılmış Flask tətbiqi — YALNIZ lab mühiti üçündür.

Bu kod Semgrep (SAST) auditi üçün nümunədir. Hər zəif sətir "# VULN:" şərhi ilə
işarələnib. Bu tətbiqi heç vaxt real mühitdə və ya açıq şəbəkədə işə salmayın.
"""
import base64
import hashlib
import os
import pickle
import sqlite3
import subprocess
from contextlib import closing

from flask import Flask, redirect, render_template, request, session, url_for

app = Flask(__name__)
app.config["SECRET_KEY"] = "dev-secret-key-12345"  # VULN: hardcoded SECRET_KEY in source code

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "users.db")

SEED_USERS = [
    ("admin", "admin123", "admin"),
    ("alice", "password1", "user"),
    ("bob", "qwerty", "user"),
]


def md5_hash(password):
    return hashlib.md5(password.encode()).hexdigest()  # VULN: MD5 is a weak, unsalted password hash


def get_db():
    return closing(sqlite3.connect(DB_PATH))


def init_db():
    with get_db() as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS users ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "username TEXT UNIQUE NOT NULL, "
            "password TEXT NOT NULL, "
            "role TEXT NOT NULL DEFAULT 'user')"
        )
        if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            conn.executemany(
                "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                [(u, md5_hash(p), r) for u, p, r in SEED_USERS],
            )
        conn.commit()


@app.route("/")
def index():
    return render_template("index.html", user=session.get("user"))


# 1. SQL injection
@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        pw_hash = md5_hash(password)
        query = f"SELECT id, username, role FROM users WHERE username = '{username}' AND password = '{pw_hash}'"  # VULN: SQL injection via f-string
        with get_db() as conn:
            row = conn.execute(query).fetchone()  # VULN: executes the unsanitized query built above
        if row:
            session["user"] = {"id": row[0], "username": row[1], "role": row[2]}
            return redirect(url_for("index"))
        error = "Yanlış istifadəçi adı və ya parol"
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


# 3. MD5 ilə parol hash-lənməsi
@app.route("/register", methods=["GET", "POST"])
def register():
    message = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        pw_hash = md5_hash(password)  # VULN: new passwords are stored as MD5 hashes
        try:
            with get_db() as conn:
                conn.execute(
                    "INSERT INTO users (username, password, role) VALUES (?, ?, 'user')",
                    (username, pw_hash),
                )
                conn.commit()
            message = f"İstifadəçi yaradıldı. Saxlanan hash: {pw_hash}"
        except sqlite3.IntegrityError:
            message = "Bu istifadəçi adı artıq mövcuddur"
    return render_template("register.html", message=message)


# 2. Command injection
@app.route("/ping", methods=["GET", "POST"])
def ping():
    output = None
    host = ""
    if request.method == "POST":
        host = request.form.get("host", "")
        count_flag = "-n" if os.name == "nt" else "-c"
        result = subprocess.run(
            f"ping {count_flag} 1 {host}",  # VULN: user input concatenated into a shell command
            shell=True,  # VULN: shell=True enables command injection
            capture_output=True,
            text=True,
            timeout=15,
        )
        output = result.stdout + result.stderr
    return render_template("ping.html", host=host, output=output)


# 4. Təhlükəli deserialization
@app.route("/profile/export")
def export_profile():
    user = session.get("user") or {"username": "guest", "role": "guest"}
    profile = {"username": user["username"], "role": user["role"], "theme": "light"}
    data = base64.b64encode(pickle.dumps(profile)).decode()  # VULN: pickle used as the exchange format for user data
    return render_template("load.html", exported=data, profile=None, error=None)


@app.route("/profile/load", methods=["GET", "POST"])
def load_profile():
    profile = None
    error = None
    if request.method == "POST":
        data = request.form.get("data", "")
        try:
            raw = base64.b64decode(data)
            profile = pickle.loads(raw)  # VULN: insecure deserialization of untrusted input (RCE)
        except Exception as exc:
            error = f"Yükləmə alınmadı: {exc}"
    return render_template("load.html", exported=None, profile=profile, error=error)


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)  # VULN: debug=True exposes the Werkzeug debugger
