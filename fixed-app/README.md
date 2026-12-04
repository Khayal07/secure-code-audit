# fixed-app

`vulnerable-app/`-in **təhlükəsiz (düzəldilmiş) versiyası**. Səhifələr və funksionallıq eynidir,
amma hər zəiflik düzəldilib. `vulnerable-app/` dəyişdirilməyib — hesabatda "əvvəl" nümunəsi kimi qalır.

Hər düzəliş `app.py`-da `# FIXED: əvvəl ... indi ...` şərhi ilə işarələnib, ki,
`vulnerable-app/app.py`-dakı `# VULN:` sətirləri ilə yan-yana müqayisə etmək asan olsun.

## İşə salma (Kali)

```bash
cd fixed-app
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
# .env-də SECRET_KEY-i təsadüfi dəyərlə əvəz edin:
python3 -c "import secrets; print(secrets.token_hex(32))"

python3 app.py
```

Brauzerdə açın: <http://127.0.0.1:5000>

`SECRET_KEY` təyin olunmayıbsa və ya 32 simvoldan qısadırsa tətbiq **başlamır** (default dəyər yoxdur).
`.env` əvəzinə dəyişəni birbaşa da vermək olar: `SECRET_KEY=... python3 app.py`.

İlk işə salınmada `users.db` yaradılır (vulnerable-app-in bazasından ayrıdır, parollar scrypt ilə hash-lənir).
Test istifadəçiləri eynidir: `admin / admin123`, `alice / password1`, `bob / qwerty`.

## Düzəlişlər

| # | Zəiflik (vulnerable-app) | Düzəliş (fixed-app) | Yoxlama |
|---|---|---|---|
| 1 | SQL injection: f-string ilə sorğu | Parametrli sorğu (`?` placeholder) + `check_password_hash` | `admin' --` → "Yanlış istifadəçi adı və ya parol" |
| 2 | Command injection: `shell=True` + string | `subprocess.run(["ping", "-c", "1", host], shell=False)` + IP/host adı validasiyası | `127.0.0.1; id` → "Yanlış host formatı" |
| 3 | MD5 parol hash (duzsuz) | `werkzeug.security.generate_password_hash` (scrypt, duzlu) | Bazada `scrypt:...` hash; hash ekranda göstərilmir |
| 4 | `pickle.loads` (RCE) | `json.loads` + tip yoxlaması | Pickle payload → "Yükləmə alınmadı" |
| 5 | Hardcoded `SECRET_KEY` | `os.environ`-dan, default yoxdur, min. 32 simvol | Açarsız başlamır |
| 6 | `debug=True` | `debug=False`, host `127.0.0.1` | Xəta zamanı debugger yoxdur |

## Bu versiyada da olmayan qorumalar (əhatə xaricində)

Bu tətbiq yalnız yuxarıdakı 6 zəifliyi düzəldir. Real istehsal tətbiqində əlavə olaraq lazım olardı:
CSRF qorunması (məs. Flask-WTF), login cəhdlərinin məhdudlaşdırılması (rate limiting),
güclü parol siyasəti, `SESSION_COOKIE_SECURE` (HTTPS) və istehsal WSGI serveri (gunicorn və s.).

## Semgrep ilə "sonra" skanı

```bash
semgrep scan --config p/python --config p/flask --config semgrep-rules/custom-rules.yml fixed-app/
```
