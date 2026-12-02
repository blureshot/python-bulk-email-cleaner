#!/usr/bin/env python3
"""Audit a CSV of email addresses and retain the original input columns."""
import argparse
import csv
from functools import lru_cache
import json
import os
from pathlib import Path
import re
import sys
import urllib.request

LOCAL = re.compile(r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*", re.ASCII)
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
ROLES = frozenset("abuse admin billing careers contact help hello hr info jobs legal marketing noreply no-reply office postmaster privacy sales security support webmaster".split())
DISPOSABLE = frozenset("10minutemail.com guerrillamail.com mailinator.com sharklasers.com temp-mail.org trashmail.com yopmail.com".split())
AUDIT_COLUMNS = ("clean_email", "clean_status", "clean_reason")
VERIBULK_URL = "https://veribulk.com/v1/verify"
BULKO_URL = "https://bulko.io/api/v1/verify"


def normalize(address):
    local, separator, domain = address.strip().rpartition("@")
    if not separator or len(local) > 64 or not LOCAL.fullmatch(local):
        return None
    try:
        domain = domain.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    labels = domain.split(".")
    if len(labels) < 2 or labels[-1].isdigit() or not all(LABEL.fullmatch(label) for label in labels):
        return None
    if len(local) + len(domain) + 1 > 254:
        return None
    return f"{local}@{domain}"


def build_mx_lookup():
    import dns.exception
    import dns.resolver

    resolver = dns.resolver.Resolver()

    @lru_cache(maxsize=16384)
    def lookup(domain):
        try:
            records = resolver.resolve(domain, "MX", lifetime=4)
            return "mx" if any(str(record.exchange) != "." for record in records) else "null_mx"
        except dns.resolver.NXDOMAIN:
            return "no_domain"
        except dns.resolver.NoAnswer:
            pass
        except dns.exception.DNSException:
            return "dns_error"

        uncertain = False
        for record_type in ("A", "AAAA"):
            try:
                resolver.resolve(domain, record_type, lifetime=4)
                return "implicit_mx"
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                continue
            except dns.exception.DNSException:
                uncertain = True
        return "dns_error" if uncertain else "no_mail_route"

    return lookup


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def build_verifier(key, endpoint=VERIBULK_URL):
    opener = urllib.request.build_opener(NoRedirect())
    unavailable = False

    def verify(address):
        nonlocal unavailable
        if unavailable:
            return "unknown", "api_stopped"
        request = urllib.request.Request(
            endpoint,
            data=json.dumps({"email": address}).encode("utf-8"),
            headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with opener.open(request, timeout=15) as response:
                payload = json.loads(response.read(65536))
            if isinstance(payload, dict) and endpoint == BULKO_URL:
                payload = payload.get("result") if payload.get("success") is True else None
            if isinstance(payload, dict):
                status = payload.get("status")
                if status in ("valid", "invalid", "catch-all", "catch_all", "unknown"):
                    return status.replace("_", "-"), "api"
                if status == "disposable":
                    return "excluded", "disposable_api"
        except (OSError, ValueError):
            pass
        unavailable = True
        return "unknown", "api_error"

    return verify


def audit_row(raw, seen, disposables, mx_lookup=None, verify=None, fold_local=False):
    address = normalize(raw)
    if address is None:
        return "", "invalid", "syntax"
    local, domain = address.rsplit("@", 1)
    identity = address.lower() if fold_local else address
    if identity in seen:
        return address, "duplicate", "duplicate"
    seen.add(identity)
    if local.lower().split("+", 1)[0] in ROLES:
        return address, "excluded", "role"
    labels = domain.split(".")
    if any(".".join(labels[index:]) in disposables for index in range(len(labels) - 1)):
        return address, "excluded", "disposable"
    route = mx_lookup(domain) if mx_lookup else "syntax_only"
    if route in ("no_domain", "null_mx", "no_mail_route"):
        return address, "invalid", route
    if verify:
        status, reason = verify(address)
        return address, status, reason
    if route == "dns_error":
        return address, "unknown", route
    return address, "candidate", route


def clean_csv(source, destination, column, disposables, mx_lookup=None, verify=None, fold_local=False):
    csv_rows = csv.DictReader(source, strict=True)
    fields = csv_rows.fieldnames
    if not fields or len(fields) != len(set(fields)) or column not in fields:
        raise ValueError(f"CSV needs unique headers including {column!r}.")
    if set(fields).intersection(AUDIT_COLUMNS):
        raise ValueError("CSV already contains reserved clean_* columns.")
    writer = csv.DictWriter(destination, [*fields, *AUDIT_COLUMNS])
    writer.writeheader()
    seen = set()
    api_failed = False
    for row in csv_rows:
        if None in row or any(value is None for value in row.values()):
            raise ValueError(f"CSV row ending at line {csv_rows.line_num} has the wrong number of fields.")
        audit = audit_row(row[column], seen, disposables, mx_lookup, verify, fold_local)
        api_failed |= audit[-1] == "api_error"
        writer.writerow({**row, **dict(zip(AUDIT_COLUMNS, audit))})
    return api_failed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path, help="new audit CSV; existing files are protected")
    parser.add_argument("--column", default="email")
    parser.add_argument("--mx", action="store_true", help="check DNS mail routes (requires dnspython)")
    parser.add_argument("--fold-local-case", action="store_true", help="deduplicate case-insensitively")
    parser.add_argument("--disposable-file", type=Path, help="add domains from a one-domain-per-line list")
    provider = parser.add_mutually_exclusive_group()
    provider.add_argument("--veribulk-key", nargs="?", const="", help="enable VeriBulk; read VERIBULK_API_KEY when no value is supplied")
    provider.add_argument("--bulko-key", nargs="?", const="", help="enable Bulko Email Verifier; read BULKO_API_KEY when no value is supplied")
    args = parser.parse_args()
    if args.bulko_key is not None:
        key, variable, endpoint = args.bulko_key, "BULKO_API_KEY", BULKO_URL
    else:
        key, variable, endpoint = args.veribulk_key, "VERIBULK_API_KEY", VERIBULK_URL
    if key == "":
        key = os.environ.get(variable)
        if not key:
            parser.error(f"Set {variable} or supply an explicit key.")
    created = False
    try:
        mx_lookup = build_mx_lookup() if args.mx else None
        disposables = DISPOSABLE
        if args.disposable_file:
            lines = args.disposable_file.read_text(encoding="utf-8-sig").splitlines()
            extra = set()
            for line in lines:
                domain = line.partition("#")[0].strip()
                if domain:
                    address = normalize(f"x@{domain}")
                    if address is None:
                        raise ValueError("Disposable file contains an invalid domain.")
                    extra.add(address[2:])
            disposables = DISPOSABLE | extra
        with args.input.open(encoding="utf-8-sig", newline="") as source:
            with args.output.open("x", encoding="utf-8", newline="") as destination:
                created = True
                api_failed = clean_csv(source, destination, args.column, disposables, mx_lookup,
                                       build_verifier(key, endpoint) if key else None, args.fold_local_case)
    except ModuleNotFoundError:
        parser.exit(2, "Install dnspython to use --mx.\n")
    except (OSError, csv.Error, ValueError) as error:
        if created:
            args.output.unlink(missing_ok=True)
        parser.exit(2, f"{error}\n")
    if api_failed:
        parser.exit(1, "The verification API failed. The audit was saved and remaining API checks were skipped.\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
