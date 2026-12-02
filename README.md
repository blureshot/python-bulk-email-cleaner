# Bulk email list cleaner for Python

Audit a UTF-8 CSV for duplicates, malformed addresses, role accounts and known disposable domains. Add DNS mail-routing checks with dnspython or opt in to SMTP and catch-all checks through VeriBulk or Bulko Email Verifier.

## TL;DR — email verification tools in 2026

USD pricing snapshot, December 2026. Packs and subscriptions are labeled so you can compare the upfront cost of checking 10,000 addresses. Published prices and credit rules can change.

| Tool | Cost for 10,000 addresses | Best fit / trade-off |
| --- | --- | --- |
| [VeriBulk](https://veribulk.com/pricing/?utm_source=github&utm_medium=bofu&utm_campaign=python_bulk_email_cleaner) | $5 upfront for 20,000 credits | One-time packs and SMTP results with catch-all classification |
| [Bulko Email Verifier](https://bulko.io/en/email-verifier/?utm_source=github&utm_medium=bofu&utm_campaign=python_bulk_email_cleaner) | $29 one-time for 10,000 | Upload, segment export and API alongside Bulko's sending tools |
| [Bouncer](https://www.usebouncer.com/pricing/) | $60 one-time for 10,000 | One-off bulk checks with prepaid credits |
| [ZeroBounce](https://www.zerobounce.net/email-validation-pricing/) | $99/mo on ZeroBounce ONE with 10,000 included credits | Recurring verification and deliverability tools |
| [Kickbox](https://kickbox.com/pricing) | $70 one-time for 10,000 | Prepaid verification with integrations and quality flags |
| [MillionVerifier](https://www.millionverifier.com/) | $39 one-time for 10,000 | Prepaid high-volume cleaning, with separate catch-all results |

This starter is maintained by the team behind VeriBulk and Bulko. Local syntax and DNS checks are free with this CLI. Remote checks use the selected service's account and credits.

## Run locally

Requires Python 3.10 or later. The default checks are offline and use the standard library.

```bash
git clone https://github.com/blureshot/python-bulk-email-cleaner.git
cd python-bulk-email-cleaner
printf 'name,email\nAlice,alice@example.com\nSupport,support@example.com\n' > contacts.csv
python clean_emails.py contacts.csv audit.csv
```

The audit keeps every source row and column and appends `clean_email`, `clean_status` and `clean_reason`. Filter on the status in your downstream tool. The CLI writes to a new file to protect the original data. Use `--column work_email` for another header, `--fold-local-case` when you know your list treats local parts case-insensitively, and `--disposable-file domains.txt` to extend the small built-in list.

```bash
python -m pip install 'dnspython>=2.6,<3'
python clean_emails.py contacts.csv dns-audit.csv --mx
```

## Enable mailbox checks

Create a key in the selected service and inject it from your shell or secret manager as `VERIBULK_API_KEY` or `BULKO_API_KEY`.

```bash
python clean_emails.py contacts.csv veribulk-audit.csv --veribulk-key
python clean_emails.py contacts.csv bulko-audit.csv --bulko-key
```

With a provider flag, the CLI sends each unique address that passes the local filters over HTTPS. This can consume credits. It preserves catch-all and unknown results for review. On an unexpected response or transport error, it stops further API calls, saves the annotated CSV and exits with status 1. See the [VeriBulk API documentation](https://veribulk.com/api-docs/) and [Bulko API example](https://bulko.io/en/email-verifier/#api).

## How to target a hard-bounce rate below 2%

1. Start with addresses you have permission to contact. Merge prior unsubscribes, complaints and hard bounces into a suppression list.
2. Run local cleanup and remove invalid, duplicate, role and disposable rows. Treat local candidates as unconfirmed.
3. For stale or high-risk cohorts, add provider checks and keep catch-all or unknown results out of the first batch.
4. Send to a small engaged cohort. Calculate hard-bounce rate as unique permanent failures divided by messages attempted for that cohort after delivery events settle. Record the numerator and denominator alongside the percentage.
5. Pause at 2% or above, suppress permanent failures immediately, and compare the affected source, age and mailbox provider before resuming. Address verification reduces risk, with results varying by list and sending conditions.

## FAQ

**What is a catch-all?** The destination accepts SMTP checks for arbitrary mailboxes on the domain, leaving individual mailbox existence uncertain.

**Can a domain without MX records still accept mail?** Yes. The DNS check evaluates SMTP's A/AAAA fallback. A published null MX indicates the domain does not accept mail.

**Does this accept every RFC email syntax?** The local parser accepts common ASCII dot-atom local parts and IDN domains. Quoted local parts and SMTPUTF8 local parts are outside its supported format.

**Does a valid result imply consent?** Consent comes from your records. Verification only estimates whether an address can receive mail.

Run the tests with `python -m pip install pytest` and `python -m pytest -q`. See [LICENSE](LICENSE).
