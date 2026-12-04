"""
vulnerable-app/app.py-ın təhlükəsiz (düzəldilmiş) versiyası.

Səhifələr və funksionallıq eynidir, amma hər zəiflik düzəldilib. Hər düzəliş
"# FIXED:" şərhi ilə işarələnib (əvvəl nə idi → indi nədir), ki, hesabatda
vulnerable-app/app.py-dakı "# VULN:" sətirləri ilə müqayisə asan olsun.
"""
import base64
import binascii
import ipaddress
import json
import os
import re
import sqlite3
import subprocess
from contextlib import closing

from dotenv import load_dotenv
from flask import Flask, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "users.db")

# .env faylı (varsa) environment-ə yüklənir; artıq təyin olunmuş dəyişənlər üstələnmir.
load_dotenv(os.path.join(BASE_DIR, ".env"))

app = Flask(__name__)

# FIXED: əvvəl SECRET_KEY kodda string literal idi ("dev-secret-key-12345"),
#        indi yalnız environment variable-dan oxunur, default dəyər YOXDUR —
#        təyin olunmayıbsa və ya çox qısadırsa tətbiq ümumiyyətlə başlamır.
SECRET_KEY = os.environ.get("SECRET_KEY")
if not SECRET_KEY or len(SECRET_KEY) < 32:
    raise RuntimeError(
        "SECRET_KEY environment variable təyin olunmayıb və ya 32 simvoldan qısadır. "
        'Yaratmaq üçün: python3 -c "import secrets; print(secrets.token_hex(32))"'
    )
app.config["SECRET_KEY"] = SECRET_KEY

SEED_USERS = [
    ("admin", "admin123", "admin"),
    ("alice", "password1", "user"),
    ("bob", "qwerty", "user"),
]

# Ping üçün icazə verilən host adı formatı (RFC 1123): nöqtə ilə ayrılmış
# hərf-rəqəm etiketləri, defis yalnız ortada. Boşluq, ";", "|", "&", "$" və
# "-" ilə başlayan dəyərlər (məs. "-f" kimi ping opsiyaları) uyğun gəlmir.
HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)


def hash_password(password):
    # FIXED: əvvəl hashlib.md5(password) idi (zəif, duzsuz, saniyədə milyardlarla yoxlanılır),
    #        indi werkzeug generate_password_hash — scrypt, hər parol üçün təsadüfi duz.
    return generate_password_hash(password)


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
                [(u, hash_password(p), r) for u, p, r in SEED_USERS],
            )
        conn.commit()


def is_valid_host(host):
    """Yalnız düzgün IPv4/IPv6 ünvanı və ya host adı qəbul edilir."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(HOSTNAME_RE.fullmatch(host))


@app.route("/")
def index():
    return render_template("index.html", user=session.get("user"))


# 1. SQL injection — düzəldilib
@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        # FIXED: əvvəl sorğu f-string ilə qurulurdu (username və hash birbaşa SQL mətninə düşürdü),
        #        indi parametrli sorğu (? placeholder) — input həmişə data kimi ötürülür, SQL kimi yox.
        with get_db() as conn:
            row = conn.execute(
                "SELECT id, username, role, password FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        # FIXED: əvvəl parolun MD5-i SQL-də müqayisə olunurdu,
        #        indi check_password_hash ilə (duzlu scrypt hash) Python-da yoxlanılır.
        if row and check_password_hash(row[3], password):
            session["user"] = {"id": row[0], "username": row[1], "role": row[2]}
            return redirect(url_for("index"))
        error = "Yanlış istifadəçi adı və ya parol"
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


# 3. Parol hash-lənməsi — düzəldilib
@app.route("/register", methods=["GET", "POST"])
def register():
    message = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not username or not password:
            message = "İstifadəçi adı və parol boş ola bilməz"
        else:
            pw_hash = hash_password(password)  # FIXED: əvvəl MD5, indi scrypt (bax: hash_password)
            try:
                with get_db() as conn:
                    conn.execute(
                        "INSERT INTO users (username, password, role) VALUES (?, ?, 'user')",
                        (username, pw_hash),
                    )
                    conn.commit()
                # FIXED: əvvəl saxlanan hash istifadəçiyə ekranda göstərilirdi, indi göstərilmir.
                message = "İstifadəçi yaradıldı"
            except sqlite3.IntegrityError:
                message = "Bu istifadəçi adı artıq mövcuddur"
    return render_template("register.html", message=message)


# 2. Command injection — düzəldilib
@app.route("/ping", methods=["GET", "POST"])
def ping():
    output = None
    host = ""
    if request.method == "POST":
        host = request.form.get("host", "").strip()
        # FIXED: əvvəl input heç yoxlanılmırdı,
        #        indi yalnız düzgün IP ünvanı və ya host adı formatına icazə verilir (allowlist).
        if not is_valid_host(host):
            output = "Yanlış host formatı. Yalnız IP ünvanı və ya host adı daxil edin."
        else:
            count_flag = "-n" if os.name == "nt" else "-c"
            try:
                # FIXED: əvvəl f"ping ... {host}" + shell=True idi (";", "|", "&&" ilə əlavə əmr icra olunurdu),
                #        indi arqumentlər siyahı kimi ötürülür və shell=False — host tək arqumentdir, shell yoxdur.
                result = subprocess.run(
                    ["ping", count_flag, "1", host],
                    shell=False,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                output = result.stdout + result.stderr
            except subprocess.TimeoutExpired:
                output = "Ping vaxt limitini keçdi"
    return render_template("ping.html", host=host, output=output)


# 4. Təhlükəli deserialization — düzəldilib
@app.route("/profile/export")
def export_profile():
    user = session.get("user") or {"username": "guest", "role": "guest"}
    profile = {"username": user["username"], "role": user["role"], "theme": "light"}
    # FIXED: əvvəl mübadilə formatı pickle.dumps idi, indi json.dumps — JSON yalnız data saxlayır, kod yox.
    data = base64.b64encode(json.dumps(profile).encode()).decode()
    return render_template("load.html", exported=data, profile=None, error=None)


@app.route("/profile/load", methods=["GET", "POST"])
def load_profile():
    profile = None
    error = None
    if request.method == "POST":
        data = request.form.get("data", "")
        try:
            raw = base64.b64decode(data, validate=True)
            # FIXED: əvvəl pickle.loads(raw) idi (istifadəçi datası ilə RCE),
            #        indi json.loads — nəticə yalnız dict/list/str/int kimi sadə tiplər ola bilər.
            profile = json.loads(raw)
            if not isinstance(profile, dict):
                raise ValueError("profil JSON obyekti olmalıdır")
        except (binascii.Error, ValueError):
            # FIXED: əvvəl exception mətni istifadəçiyə göstərilirdi, indi ümumi mesaj.
            profile = None
            error = "Yükləmə alınmadı: data düzgün base64 JSON profili deyil"
    return render_template("load.html", exported=None, profile=profile, error=error)


init_db()

if __name__ == "__main__":
    # FIXED: əvvəl debug=True idi (Werkzeug debugger → brauzerdən Python konsolu),
    #        indi debug=False; host 127.0.0.1 qalır (yalnız lokal giriş).
    app.run(host="127.0.0.1", port=5000, debug=False)
