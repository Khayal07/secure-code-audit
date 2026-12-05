# secure-code-audit
Static code analysis and secret scanning with Semgrep and Gitleaks
Static code analysis (Semgrep) and secret scanning (Gitleaks) project.

## HTML hesabat skripti

`scripts/generate_report.py` Semgrep və Gitleaks-in JSON nəticələrini tək, müstəqil HTML hesabatda birləşdirir
(CSS faylın içindədir, xarici fayl yoxdur). Yalnız Python standart kitabxanası istifadə olunur — `pip install` lazım deyil.

### 1. Nəticə fayllarını al

```bash
# Semgrep (JSON formatında)
semgrep scan --config p/python --config p/flask --config semgrep-rules/custom-rules.yml \
  --json --output semgrep.json vulnerable-app/

# Gitleaks (JSON formatında, bütün git tarixçəsi)
gitleaks git --redact --report-format json --report-path gitleaks.json .
```

### 2. Hesabatı yarat

```bash
python3 scripts/generate_report.py --semgrep semgrep.json --gitleaks gitleaks.json --output report.html
```

| Arqument | Default | Təsvir |
|---|---|---|
| `--semgrep` | `semgrep.json` | Semgrep `--json` çıxışı |
| `--gitleaks` | `gitleaks.json` | Gitleaks JSON hesabatı |
| `--output` | `report.html` | Yaradılacaq HTML fayl |

Default fayllar cari qovluqda varsa, skript arqumentsiz də işləyir: `python3 scripts/generate_report.py`.
Fayllardan biri yoxdursa, hesabat digəri ilə yaradılır və olmayan bölmədə bu qeyd olunur.
İkisi də yoxdursa, skript xəta ilə dayanır.

### Hesabatda nə var

- **Xülasə kartları:** Semgrep tapıntı sayı, Gitleaks tapıntı sayı, severity-yə görə bölgü (ERROR / WARNING).
- **Semgrep cədvəli:** qayda, fayl:sətir, severity, mesaj, CWE (cwe.mitre.org keçidi ilə).
  ERROR sətirləri qırmızı, WARNING sətirləri sarı rənglənir.
- **Gitleaks cədvəli:** RuleID, fayl:sətir, commit, entropy.
- **Sirr hesabata yazılmır:** Gitleaks JSON-dakı `Secret` və `Match` sahələri oxunmur, yerinə `***` göstərilir.
  Ona görə hesabatı paylaşmaq sirri yenidən sızdırmır.
