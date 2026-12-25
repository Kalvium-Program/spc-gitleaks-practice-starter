# Gitleaks Practice: Find a Planted Dummy Secret

Four small practice repositories, each with **one dummy credential** hidden in its history. The values look like real keys so Gitleaks recognises them, but they are made up and work nowhere. Never use this pattern with real secrets.

| File | Purpose |
|---|---|
| `repos/practice-a.bundle` … `practice-d.bundle` | Practice repositories with full Git history. Your mentor assigns one letter. |
| `finding_check.py` | Result check: report redacted, from this repo, and your finding matches it. Writes `result-check.log`. |
| `secret-finding-template.md` | Copy this to `secret-finding.md` and fill it in. |

## Open your assigned repository

```sh
git clone repos/practice-a.bundle practice-a
cd practice-a
```

## Scan the full history, redacted

```sh
gitleaks git . --redact -v
gitleaks git . --redact --report-format json --report-path gitleaks-report.json
```

`--redact` replaces every secret value with `REDACTED`. Always use it. `gitleaks git` scans every commit; `gitleaks dir` scans only the files as they are now.

## Check your evidence

```sh
cp ../secret-finding-template.md secret-finding.md   # then fill it in
python3 ../finding_check.py gitleaks-report.json secret-finding.md
```

Requires Git, Python 3 and Gitleaks 8.19 or newer (`gitleaks version`). Gitleaks is free and open source: https://github.com/gitleaks/gitleaks
