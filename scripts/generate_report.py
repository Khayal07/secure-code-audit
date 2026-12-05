#!/usr/bin/env python3
"""Semgrep və Gitleaks JSON nəticələrini tək HTML hesabatda birləşdirir.

Yalnız standart kitabxana istifadə olunur (pip install lazım deyil).

İstifadə:
    python3 scripts/generate_report.py --semgrep semgrep.json --gitleaks gitleaks.json --output report.html

Nəticə fayllarının alınması:
    semgrep scan --config p/python --config p/flask --config semgrep-rules/custom-rules.yml --json --output semgrep.json <qovluq>
    gitleaks git --redact --report-format json --report-path gitleaks.json .

Təhlükəsizlik: Gitleaks-in tapdığı sirr (Secret, Match sahələri) hesabata HEÇ VAXT yazılmır — yerinə "***" göstərilir.
"""

import argparse
import html
import json
import re
import sys
from datetime import datetime
from pathlib import Path

SEVERITY_ORDER = {"ERROR": 0, "WARNING": 1, "INFO": 2}
CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)
REDACTED = "***"


# ---------------------------------------------------------------------------
# Oxuma
# ---------------------------------------------------------------------------
def load_json(path):
    """JSON faylını oxuyur. Fayl yoxdursa None qaytarır, JSON səhvdirsə proqramı dayandırır."""
    p = Path(path)
    if not p.is_file():
        print(f"[!] Fayl tapılmadı: {path}", file=sys.stderr)
        return None
    try:
        with p.open(encoding="utf-8") as f:
            return json.load(f)
    except json.JSONDecodeError as e:
        sys.exit(f"[x] {path} etibarlı JSON deyil: {e}")


def line_key(line):
    """Sıralama üçün: sətir nömrəsi yoxdursa ("?") sona düşsün, int/str müqayisəsi çökməsin."""
    return line if isinstance(line, int) else 10**9


def parse_cwes(value):
    """Semgrep metadata.cwe (siyahı və ya mətn) -> [(\"CWE-89\", \"tam ad\"), ...]."""
    if not value:
        return []
    items = value if isinstance(value, list) else [value]
    cwes = []
    for item in items:
        text = str(item)
        m = CWE_RE.search(text)
        if m:
            cwes.append((f"CWE-{m.group(1)}", text))
    return cwes


def parse_semgrep(data):
    """Semgrep --json çıxışından tapıntıları çıxarır."""
    findings = []
    for r in (data or {}).get("results", []) or []:
        extra = r.get("extra", {}) or {}
        check_id = r.get("check_id", "?")
        findings.append({
            "rule": check_id.rsplit(".", 1)[-1],
            "rule_id": check_id,
            "path": str(r.get("path", "?")).replace("\\", "/"),
            "line": (r.get("start") or {}).get("line", "?"),
            "severity": str(extra.get("severity", "INFO")).upper(),
            "message": " ".join(str(extra.get("message", "")).split()),
            "cwes": parse_cwes((extra.get("metadata") or {}).get("cwe")),
        })
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["path"], line_key(f["line"])))
    return findings


def parse_gitleaks(data):
    """Gitleaks JSON hesabatından tapıntıları çıxarır. Secret/Match sahələri qəsdən oxunmur."""
    findings = []
    for r in data or []:
        entropy = r.get("Entropy")
        findings.append({
            "rule": r.get("RuleID", "?"),
            "description": r.get("Description", ""),
            "path": str(r.get("File", "?")).replace("\\", "/"),
            "line": r.get("StartLine", "?"),
            "commit": str(r.get("Commit", ""))[:7] or "—",
            "entropy": f"{entropy:.2f}" if isinstance(entropy, (int, float)) else "—",
            "secret": REDACTED,
        })
    findings.sort(key=lambda f: (f["commit"], f["path"], line_key(f["line"])))
    return findings


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------
def e(value):
    return html.escape(str(value), quote=True)


CSS = """
:root{--bg:#f6f7f9;--card:#fff;--text:#1d2330;--muted:#667085;--border:#e3e6eb;
--err:#c62828;--err-bg:#fdecec;--warn:#9a6700;--warn-bg:#fff6dc;--info:#1f5fae;--info-bg:#e8f1fc;--ok:#1a7f37}
@media (prefers-color-scheme:dark){:root{--bg:#14171c;--card:#1d2128;--text:#e6e8eb;--muted:#9aa3af;
--border:#2e333b;--err:#ff8a80;--err-bg:#3a1f1f;--warn:#f5c451;--warn-bg:#3a3018;--info:#8ab4f8;--info-bg:#1c2a3d;--ok:#56d364}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1200px;margin:0 auto;padding:32px 16px 48px}
header{border-bottom:2px solid var(--border);padding-bottom:16px;margin-bottom:24px}
h1{font-size:26px;margin:0 0 4px}
h2{font-size:19px;margin:36px 0 12px}
.meta{color:var(--muted);font-size:13px}
.meta code{font-size:12px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:16px;border-top:4px solid var(--muted)}
.card .num{font-size:32px;font-weight:700;line-height:1.1}
.card .lbl{color:var(--muted);font-size:13px}
.card.err{border-top-color:var(--err)}.card.err .num{color:var(--err)}
.card.warn{border-top-color:var(--warn)}.card.warn .num{color:var(--warn)}
.card.info{border-top-color:var(--info)}.card.info .num{color:var(--info)}
.card.ok{border-top-color:var(--ok)}.card.ok .num{color:var(--ok)}
.table-wrap{overflow-x:auto;background:var(--card);border:1px solid var(--border);border-radius:10px}
table{border-collapse:collapse;width:100%;min-width:760px}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--border);vertical-align:top}
th{font-size:12px;font-weight:600;color:var(--muted);background:var(--bg);white-space:nowrap}
tr:last-child td{border-bottom:none}
tr.sev-ERROR{background:var(--err-bg)}tr.sev-ERROR td:first-child{box-shadow:inset 4px 0 var(--err)}
tr.sev-WARNING{background:var(--warn-bg)}tr.sev-WARNING td:first-child{box-shadow:inset 4px 0 var(--warn)}
tr.sev-INFO td:first-child{box-shadow:inset 4px 0 var(--info)}
.badge{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11px;font-weight:700;letter-spacing:.03em;white-space:nowrap}
.b-ERROR{background:var(--err);color:#fff}.b-WARNING{background:var(--warn);color:#fff}.b-INFO{background:var(--info);color:#fff}
@media (prefers-color-scheme:dark){.b-ERROR,.b-WARNING,.b-INFO{color:#111}}
.cwe{display:inline-block;margin:0 4px 2px 0;padding:1px 6px;border:1px solid var(--border);border-radius:4px;
font:12px ui-monospace,Consolas,monospace;color:var(--text);text-decoration:none;background:var(--card);white-space:nowrap}
.cwe:hover{border-color:var(--info)}
.rule{font-weight:600}
.rid,.muted{color:var(--muted);font-size:12px}
code,.mono{font-family:ui-monospace,Consolas,monospace;font-size:13px}
td.mono{white-space:nowrap}
.secret{font-family:ui-monospace,Consolas,monospace;color:var(--muted)}
.empty{background:var(--card);border:1px dashed var(--border);border-radius:10px;padding:20px;color:var(--ok);font-weight:600}
.missing{background:var(--card);border:1px dashed var(--border);border-radius:10px;padding:20px;color:var(--muted)}
footer{margin-top:40px;color:var(--muted);font-size:12px}
@media print{body{background:#fff}.table-wrap{overflow:visible}table{min-width:0}tr{break-inside:avoid}}
"""


def render_cwes(cwes):
    if not cwes:
        return '<span class="muted">—</span>'
    parts = []
    for cwe_id, full in cwes:
        num = cwe_id.split("-")[1]
        parts.append(f'<a class="cwe" href="https://cwe.mitre.org/data/definitions/{e(num)}.html" '
                     f'title="{e(full)}" target="_blank" rel="noopener">{e(cwe_id)}</a>')
    return "".join(parts)


def render_semgrep(findings, source):
    if findings is None:
        return f'<p class="missing">Semgrep nəticə faylı tapılmadı: <code>{e(source)}</code></p>'
    if not findings:
        return '<p class="empty">✓ Semgrep tapıntısı yoxdur.</p>'
    rows = []
    for i, f in enumerate(findings, 1):
        sev = f["severity"] if f["severity"] in SEVERITY_ORDER else "INFO"
        rows.append(
            f'<tr class="sev-{sev}">'
            f"<td>{i}</td>"
            f'<td><span class="badge b-{sev}">{e(f["severity"])}</span></td>'
            f'<td><div class="rule">{e(f["rule"])}</div><div class="rid">{e(f["rule_id"])}</div></td>'
            f'<td class="mono">{e(f["path"])}:{e(f["line"])}</td>'
            f"<td>{render_cwes(f['cwes'])}</td>"
            f'<td>{e(f["message"])}</td>'
            "</tr>"
        )
    return (
        '<div class="table-wrap"><table><thead><tr>'
        "<th>#</th><th>Severity</th><th>Qayda</th><th>Fayl:sətir</th><th>CWE</th><th>Mesaj</th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"
    )


def render_gitleaks(findings, source):
    if findings is None:
        return f'<p class="missing">Gitleaks nəticə faylı tapılmadı: <code>{e(source)}</code></p>'
    if not findings:
        return '<p class="empty">✓ Gitleaks sızma tapmadı.</p>'
    rows = []
    for i, f in enumerate(findings, 1):
        rows.append(
            '<tr class="sev-ERROR">'
            f"<td>{i}</td>"
            f'<td><div class="rule">{e(f["rule"])}</div><div class="rid">{e(f["description"])}</div></td>'
            f'<td class="mono">{e(f["path"])}:{e(f["line"])}</td>'
            f'<td class="mono">{e(f["commit"])}</td>'
            f'<td class="mono">{e(f["entropy"])}</td>'
            f'<td class="secret" title="Sirr hesabata yazılmır">{e(f["secret"])}</td>'
            "</tr>"
        )
    return (
        '<div class="table-wrap"><table><thead><tr>'
        "<th>#</th><th>Qayda (RuleID)</th><th>Fayl:sətir</th><th>Commit</th><th>Entropy</th><th>Sirr</th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"
    )


def card(num, label, cls=""):
    return f'<div class="card {cls}"><div class="num">{e(num)}</div><div class="lbl">{e(label)}</div></div>'


def build_html(semgrep, gitleaks, args, semgrep_version):
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    sg_count = len(semgrep) if semgrep is not None else "—"
    gl_count = len(gitleaks) if gitleaks is not None else "—"
    sev = {k: 0 for k in SEVERITY_ORDER}
    for f in semgrep or []:
        sev[f["severity"] if f["severity"] in sev else "INFO"] += 1

    total = (len(semgrep or []) + len(gitleaks or []))
    cards = [
        card(sg_count, "Semgrep tapıntı", "ok" if semgrep == [] else ""),
        card(gl_count, "Gitleaks tapıntı (sızma)", "ok" if gitleaks == [] else ("err" if gitleaks else "")),
        card(sev["ERROR"], "Semgrep · ERROR", "err" if sev["ERROR"] else "ok"),
        card(sev["WARNING"], "Semgrep · WARNING", "warn" if sev["WARNING"] else "ok"),
    ]
    if sev["INFO"]:
        cards.append(card(sev["INFO"], "Semgrep · INFO", "info"))

    sg_ver = f" · Semgrep {e(semgrep_version)}" if semgrep_version else ""
    status = ("✓ Tapıntı yoxdur" if total == 0 and semgrep is not None and gitleaks is not None
              else f"Cəmi {total} tapıntı")

    return f"""<!doctype html>
<html lang="az">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Təhlükəsizlik audit hesabatı</title>
<style>{CSS}</style>
</head>
<body>
<main>
<header>
  <h1>Təhlükəsizlik audit hesabatı</h1>
  <div class="meta">Semgrep (SAST) + Gitleaks (sirr skanı) · Yaradılıb: {e(now)}{sg_ver}</div>
  <div class="meta">Mənbə: <code>{e(args.semgrep)}</code>, <code>{e(args.gitleaks)}</code> · {e(status)}</div>
</header>

<section class="cards">
{"".join(cards)}
</section>

<h2>Semgrep tapıntıları</h2>
{render_semgrep(semgrep, args.semgrep)}

<h2>Gitleaks tapıntıları</h2>
{render_gitleaks(gitleaks, args.gitleaks)}

<footer>Gitleaks-in tapdığı sirlər hesabata yazılmır ("{REDACTED}"). CWE keçidləri cwe.mitre.org-a aparır.</footer>
</main>
</body>
</html>
"""


def main():
    # Windows konsolu (cp1252) Azərbaycan hərflərini çap edə bilmir -> UTF-8-ə keçirik
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass

    parser = argparse.ArgumentParser(description="Semgrep + Gitleaks JSON nəticələrindən HTML hesabat yaradır.")
    parser.add_argument("--semgrep", default="semgrep.json", help="Semgrep --json çıxışı (default: semgrep.json)")
    parser.add_argument("--gitleaks", default="gitleaks.json", help="Gitleaks JSON hesabatı (default: gitleaks.json)")
    parser.add_argument("--output", default="report.html", help="HTML çıxış faylı (default: report.html)")
    args = parser.parse_args()

    sg_data = load_json(args.semgrep)
    gl_data = load_json(args.gitleaks)
    if sg_data is None and gl_data is None:
        sys.exit("[x] Heç bir nəticə faylı tapılmadı — hesabat yaradılmadı.")

    semgrep = parse_semgrep(sg_data) if sg_data is not None else None
    gitleaks = parse_gitleaks(gl_data) if gl_data is not None else None
    semgrep_version = sg_data.get("version") if isinstance(sg_data, dict) else None

    out = Path(args.output)
    out.write_text(build_html(semgrep, gitleaks, args, semgrep_version), encoding="utf-8", newline="\n")

    sg = len(semgrep) if semgrep is not None else "fayl yoxdur"
    gl = len(gitleaks) if gitleaks is not None else "fayl yoxdur"
    print(f"[+] Hesabat yaradıldı: {out}  (Semgrep: {sg}, Gitleaks: {gl})")


if __name__ == "__main__":
    main()
