# vulnerable-app

> **XƏBƏRDARLIQ:** bu tətbiq **bilərəkdən zəif** yazılıb və **yalnız lab mühiti üçündür**.
> Onu real serverdə, açıq şəbəkədə və ya həssas məlumatların olduğu maşında işə salmayın.
> Command injection və pickle deserialization zəiflikləri maşında ixtiyari kod icrasına imkan verir.

Information Security fənni üzrə layihədə Semgrep (SAST) auditi üçün nümunə Flask tətbiqi.
Zəif sətirlər `app.py`-da `# VULN:` şərhi ilə işarələnib.

## İşə salma (Kali)

```bash
cd vulnerable-app
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python3 app.py
```

Brauzerdə açın: <http://127.0.0.1:5000>

İlk işə salınmada `users.db` (SQLite) avtomatik yaradılır. Bazanı sıfırlamaq üçün
tətbiqi dayandırıb `users.db` faylını silin.

Test istifadəçiləri:

| İstifadəçi | Parol     | Rol   |
|------------|-----------|-------|
| admin      | admin123  | admin |
| alice      | password1 | user  |
| bob        | qwerty    | user  |

## Zəifliklər

| # | Səhifə                         | Zəiflik                              | Lab üçün nümunə             |
|---|--------------------------------|--------------------------------------|-----------------------------|
| 1 | `/login`                       | SQL injection (f-string ilə sorğu)   | İstifadəçi adı: `admin' --` |
| 2 | `/ping`                        | Command injection (`shell=True`)     | Host: `127.0.0.1; id`       |
| 3 | `/register`                    | Parolun MD5 ilə hash-lənməsi         | Saxlanan hash ekranda görünür |
| 4 | `/profile/export`, `/profile/load` | `pickle.loads` ilə deserialization | Export datası geri yüklənir |
| 5 | `app.py`                       | Hardcoded `SECRET_KEY`, `debug=True` | Kodda birbaşa görünür       |

## Semgrep ilə skan

```bash
semgrep scan --config auto vulnerable-app/
```
