"""Result check for the Gitleaks practice.

  python3 finding_check.py gitleaks-report.json secret-finding.md

Checks that the report is redacted, that it came from this repository's history, and that your
finding names a file, commit and rule that really appear in the report. Writes result-check.log.
Standard library only. Practice repositories hold dummy values only.
"""
import json, re, subprocess, sys
from pathlib import Path

if len(sys.argv) != 3:
    sys.exit(__doc__)
report, notes = Path(sys.argv[1]), Path(sys.argv[2])
out, ok = ['LOCAL RESULT · Gitleaks finding check', f'Repository: {Path.cwd().name}', ''], []


def res(name, passed):
    ok.append(passed); out.append(f'{name}: {"Pass" if passed else "Fail"}')


try:
    findings = json.loads(report.read_text())
except (FileNotFoundError, json.JSONDecodeError):
    sys.exit(f'{report} is missing or not a Gitleaks JSON report. Rerun gitleaks with --report-format json.')
text = notes.read_text() if notes.exists() else ''
res('Report has at least one finding', isinstance(findings, list) and len(findings) > 0)
res('Every secret in the report is redacted', all(f.get('Secret') == 'REDACTED' for f in findings))
commits = subprocess.run(['git', 'rev-list', '--all'], capture_output=True, text=True).stdout.split()
res('Report commits belong to this repository', bool(findings) and all(f.get('Commit') in commits for f in findings))
hit = next((f for f in findings if f.get('File', '') in text and f.get('Commit', '')[:7] in text and f.get('RuleID', '') in text), None)
res('secret-finding.md names a file, commit (7+ characters) and rule from the report', hit is not None)
leaked = any(len(m) >= 16 and m != 'REDACTED' for m in re.findall(r'[A-Za-z0-9_\-]{16,}', text) if any(m.startswith(p) for p in ('ghp_', 'AKIA', 'xoxb-', 'sk_live_', 'glpat-')))
res('No unredacted secret value in secret-finding.md', not leaked and text != '')
low = text.lower()
low = low.split('## response', 1)[1] if '## response' in low else low
order = [low.find(w) for w in ('revoke', 'rotate', 'remove')]
res('Response steps appear in the order revoke, rotate, remove', all(i >= 0 for i in order) and order == sorted(order))
if hit:
    out += ['', f'Matched finding: {hit["RuleID"]} in {hit["File"]} at commit {hit["Commit"][:7]}']
out += ['', f'Overall: {"Pass" if all(ok) else "Fail"}', '', 'This checks a local practice repository with dummy values. It does not scan any real service.']
Path('result-check.log').write_text('\n'.join(out) + '\n'); print('\n'.join(out))
