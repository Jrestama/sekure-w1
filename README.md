# Sekure IT — W1 Website & Email Security Check

A command-line tool that runs a **passive hygiene review** of a small business's domain:
email authentication, HTTPS, and domain registration. It produces a plain-English Markdown
report with PASS / WARN / FAIL for each item, why it matters, and how to fix it.

> **This is not a penetration test.** It only reads public information (DNS records,
> the public website, and registry data). No scanning, brute forcing, or login attempts.

## Authorization

Only run this against domains you own or have **written authorization** to check.
Sekure IT runs it for clients only with a signed authorization form.

## What it checks

| # | Area | Checks |
|---|------|--------|
| 1 | MX | Records present; email provider (Google Workspace, Microsoft 365, Zoho, Namecheap forwarding, other) |
| 2 | SPF | Present, exactly one record, ends in `-all`/`~all`, DNS lookups ≤ 10 |
| 3 | DMARC | Present, policy (none/quarantine/reject), `rua` reporting address |
| 4 | DKIM | Keys at common selectors (google, selector1, selector2, default, and more) |
| 5 | HTTPS | http→https redirect, certificate validity and days to expiry, HSTS, main security headers |
| 6 | Registration | Registrar, domain expiry, transfer lock (via RDAP) |

The report ends with a **Manual checks** list for things public lookups can't see
(registrar MFA, auto-renew, DKIM signing enabled, admin MFA, domain ownership).

## Install

```bash
git clone https://github.com/<your-username>/sekure-w1.git
cd sekure-w1
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
python w1_check.py example.com
```

Results print to the terminal and a report is saved to `reports/<domain>_<date>.md`.
The `reports/` folder is git-ignored so client data is never committed.

Bulk mode (asks you to confirm written authorization first):

```bash
cp domains.example.txt domains.txt   # then edit domains.txt
python w1_check.py --file domains.txt --docx
```

Writes one report per domain plus `reports/summary_<date>.csv`.

## Limitations

- **DKIM:** DNS can't list all selectors, so a missing key at common selectors is a WARN,
  not a FAIL. Custom selectors need a manual check.
- **Security headers:** the check confirms each header is *present*, not that its value is strong.
- **Hosted platforms** (Carrd, Wix, Squarespace) may not allow custom headers; findings there
  are platform limitations, not client mistakes.
- **RDAP:** some country-code domains don't publish RDAP; those results show as INFO (skipped).

## Roadmap (V2)

- [ ] SSL Labs API grade (polite use, cached results)
- [ ] Branded .docx report via Pandoc with cover page and executive summary
- [ ] Bulk mode: `--file domains.txt` with one report each plus a summary CSV
- [ ] 0–100 score weighted from FAIL/WARN items
- [ ] Detect hosted platforms and label header findings accordingly

## License

MIT
