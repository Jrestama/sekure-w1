"""W1 Website & Email Security Check - Sekure IT.

Passive, public lookups only (DNS, HTTPS, RDAP). This is a hygiene review,
NOT a penetration test. Only run it against domains you own or have
written authorization to check.

Usage:
    python w1_check.py example.com
"""
import re
import shutil
from xml.sax.saxutils import escape
import argparse
import csv
import os
import socket
import ssl
import subprocess
import time
from datetime import date, datetime, timezone
from urllib.parse import urlparse

import dns.exception
import dns.resolver
import requests

PASS = "PASS"
WARN = "WARN"
FAIL = "FAIL"
INFO = "INFO"

DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "mail", "m1", "s1"]
USER_AGENT = "SekureIT-W1-Check/1.0 (passive hygiene review)"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPORTS_DIR = os.path.join(BASE_DIR, "reports")
SPOOF_TEMPLATE = os.path.join(BASE_DIR, "templates", "w1_spoof_illustration.svg")

# Longest domain that still fits on the picture's From line
MAX_ILLUSTRATION_DOMAIN = 36

# Letters, digits and hyphens, then one or more ".part" pieces
DOMAIN_PATTERN = re.compile(r"[a-z0-9-]+(\.[a-z0-9-]+)+")

# (wording for the card, short label for the gate)
POLICY_WORDING = {
    "missing": ("not set up (missing)", "missing"),
    "none": ("p=none (monitor only)", "p=none"),
    "invalid": ("invalid record", "invalid"),
}

SCENARIOS = {
    "invoice": {
        "SUBJECT": "Updated bank details for invoice #10482",
        "SENDER_NAME": "Accounts",
        "RECIPIENT": "Dana Ortiz (your customer)",
        "GREETING": "Hi Dana,",
        "BODY_1": "Our bank account has changed. Please send the",
        "BODY_2": "payment for invoice #10482 ($18,450.00) below.",
        "URGENT_LINE": "Please pay today to avoid a late fee.",
        "SIGNOFF": "Thanks, Accounts team",
    },
    "law": {
        "SUBJECT": "Updated wire instructions: settlement funds",
        "SENDER_NAME": "Billing",
        "RECIPIENT": "Marcus Reyes (your client)",
        "GREETING": "Dear Mr. Reyes,",
        "BODY_1": "Our trust account has changed. Please wire your",
        "BODY_2": "settlement funds ($48,250.00) to the account below.",
        "URGENT_LINE": "To keep your closing on schedule, send it today.",
        "SIGNOFF": "Regards, Billing Department",
    },
}
SPOOF_INTRO = {
    "missing": "Your domain has no DMARC record, so receiving email servers get no instructions about fake email that uses your address.",
    "none": "Your DMARC policy is p=none (monitoring only), which asks receiving email servers to take no action on fake email that uses your address.",
    "invalid": "Your DMARC record isn't valid, so receiving email servers may ignore it and deliver fake email that uses your address.",
}
ALLOWED_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789-.")


def is_safe_domain(domain):
    """Return True only for plain domain names like example.com."""
    if len(domain) > MAX_ILLUSTRATION_DOMAIN:
        return False
    return DOMAIN_PATTERN.fullmatch(domain) is not None


def dmarc_spoof_case(findings):
    """Return 'missing', 'invalid' or 'none' if spoofing is possible, otherwise None."""
    for f in findings:
        if f["check"] == "DMARC record" and f["status"] == FAIL:
            if f["detail"].startswith("No DMARC record"):
                return "missing"
            return "invalid"
        if f["check"] == "DMARC policy" and f["status"] == FAIL:
            return "invalid"
        if f["check"] == "DMARC policy" and f["status"] == WARN:
            return "none"
    return None


def make_spoof_illustration(domain, case, scenario="invoice"):
    """Fill the SVG template for this client and convert it to PNG. Returns the PNG path, or None."""
    if not is_safe_domain(domain):
        print(f"Note: {domain} is too long or unusual for the illustration, so it was skipped.")
        return None
    if shutil.which("rsvg-convert") is None:
        print("Note: rsvg-convert isn't installed, so the illustration was skipped. Run: sudo apt install librsvg2-bin")
        return None
    try:
        with open(SPOOF_TEMPLATE, encoding="utf-8") as file:
            svg = file.read()
    except FileNotFoundError:
        print(f"Note: {SPOOF_TEMPLATE} not found, so the illustration was skipped.")
        return None

    card_text, gate_label = POLICY_WORDING[case]
    values = dict(SCENARIOS[scenario])
    values["CLIENT_DOMAIN"] = domain
    values["POLICY_TEXT"] = card_text
    values["POLICY_SHORT"] = gate_label

    for name, value in values.items():
        svg = svg.replace("{" + name + "}", escape(value))

    leftover = re.search(r"\{[A-Z0-9_]+\}", svg)
    if leftover:
        print(f"Note: placeholder {leftover.group()} wasn't filled, so the illustration was skipped.")
        return None

    os.makedirs(REPORTS_DIR, exist_ok=True)
    base = os.path.join(REPORTS_DIR, f"{domain}_{date.today().isoformat()}_spoof")
    svg_path = base + ".svg"
    png_path = base + ".png"
    with open(svg_path, "w", encoding="utf-8") as file:
        file.write(svg)
    try:
        subprocess.run(["rsvg-convert", "--zoom", "2", "--output", png_path, svg_path], check=True)
    except subprocess.CalledProcessError as error:
        print(f"Note: rsvg-convert failed (exit code {error.returncode}), so the illustration was skipped.")
        return None
    return png_path


def finding(check, status, detail, why, fix=""):
    """Package one result as a dictionary so every check looks the same."""
    return {
        "check": check,
        "status": status,
        "detail": detail,
        "why": why,
        "fix": fix,
    }


def clean_domain(raw):
    """Turn messy input like 'https://www.Example.com/ # Acme' into 'example.com'."""
    domain = raw.replace("\ufeff", "").split("#")[0].split(",")[0].strip().lower()
    for prefix in ("https://", "http://"):
        if domain.startswith(prefix):
            domain = domain[len(prefix) :]
    domain = domain.split("/")[0]
    domain = domain.split("@")[-1]
    domain = domain.split(":")[0]
    domain = domain.rstrip(".")
    if domain.startswith("www."):
        domain = domain[4:]
    return domain


def is_valid_domain(domain):
    """True only for something shaped like a public domain name (not an IP or a typo)."""
    if "." not in domain or domain.startswith(".") or ".." in domain:
        return False
    if domain.replace(".", "").isdigit():
        return False
    return all(ch in ALLOWED_CHARS for ch in domain)


def network_ok():
    """Quick DNS test so an offline laptop doesn't produce a fake report."""
    try:
        dns.resolver.resolve("example.com", "A", lifetime=5)
        return True
    except dns.exception.DNSException:
        return False


def guess_provider(mx_hosts):
    """Guess the email provider from the MX host names."""
    joined = " ".join(mx_hosts)
    if "google.com" in joined or "googlemail.com" in joined:
        return "Google Workspace"
    if "mail.protection.outlook.com" in joined:
        return "Microsoft 365"
    if "zoho." in joined:
        return "Zoho Mail"
    if "registrar-servers.com" in joined:
        return "Namecheap email forwarding"
    return "Other"


def check_mx(domain):
    """Check 1: MX records and email provider."""
    try:
        answers = dns.resolver.resolve(domain, "MX")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return [
            finding(
                "MX records",
                FAIL,
                "No MX records found.",
                "Without MX records, other servers don't know where to deliver this domain's email.",
                "Add the MX records your email provider gives you (Google Workspace or Microsoft 365 admin console).",
            )
        ]
    except dns.exception.DNSException as error:
        return [
            finding(
                "MX records",
                WARN,
                f"MX lookup failed: {error.__class__.__name__}",
                "The check couldn't finish, so email delivery is unverified.",
                "Re-run the check. If it keeps failing, look at the domain's DNS hosting.",
            )
        ]

    records = sorted((r.preference, str(r.exchange).rstrip(".").lower()) for r in answers)
    hosts = [host for _, host in records]
    provider = guess_provider(hosts)
    detail = f"Provider: {provider}. MX: " + ", ".join(f"{p} {h}" for p, h in records)
    return [
        finding(
            "MX records",
            PASS,
            detail,
            "MX records tell the world where to deliver email; knowing the provider tells us where DKIM and admin settings live.",
        )
    ]


def get_txt(name):
    """Return TXT records as strings. [] = none exist, None = lookup failed."""
    try:
        answers = dns.resolver.resolve(name, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.exception.DNSException:
        return None
    records = []
    for r in answers:
        text = b"".join(r.strings).decode("utf-8", errors="replace")
        records.append(text)
    return records


def get_spf(domain):
    """Return SPF records or None if the lookup failed."""
    txt = get_txt(domain)
    if txt is None:
        return None
    return [t.strip() for t in txt if t.strip().lower() == "v=spf1" or t.strip().lower().startswith("v=spf1 ")]


def count_lookups(domain, depth=0):
    """Count DNS lookups an SPF record causes, following include: and redirect=."""
    if depth > 10:
        return 99  # a loop or absurd nesting: treat as way over the limit
    records = get_spf(domain)
    if not records:
        return 0
    total = 0
    for term in records[0].lower().split()[1:]:
        term = term.lstrip("+-~?")
        if term.startswith("include:") or term.startswith("redirect="):
            total += 1
            if term.startswith("include:"):
                target = term.split(":", 1)[1]
            else:
                target = term.split("=", 1)[1]
            total += count_lookups(target, depth + 1)
        elif term in ("a", "mx", "ptr") or term.startswith(("a:", "a/", "mx:", "mx/", "ptr:", "exists:")):
            total += 1
    return total


def check_spf(domain):
    """Check 2: SPF present, single record, -all/~all ending, lookup count."""
    records = get_spf(domain)
    if records is None:
        return [
            finding(
                "SPF record",
                WARN,
                "SPF lookup failed (DNS error or timeout).",
                "The check couldn't finish, so SPF is unverified.",
                "Re-run the check. If it keeps failing, look at the domain's DNS hosting.",
            )
        ]
    if not records:
        return [
            finding(
                "SPF record",
                FAIL,
                "No SPF record found.",
                "Without SPF, anyone can send email pretending to be this domain and receivers have no list to check against.",
                "Add one TXT record at the root, e.g. Google Workspace: v=spf1 include:_spf.google.com ~all",
            )
        ]
    if len(records) > 1:
        return [
            finding(
                "SPF record",
                FAIL,
                f"{len(records)} SPF records found (only one is allowed).",
                "Two SPF records make SPF invalid, so receivers treat it as if there were none.",
                "Merge them into a single v=spf1 record with all the include: entries, then delete the extra.",
            )
        ]

    spf = records[0]
    results = [
        finding(
            "SPF record",
            PASS,
            f"One SPF record: {spf}",
            "SPF lists the servers allowed to send email for this domain.",
        )
    ]

    last = spf.lower().split()[-1]
    if last in ("-all", "~all"):
        results.append(
            finding(
                "SPF ending",
                PASS,
                f"Ends in {last}.",
                "Mail from servers not on the list is rejected (-all) or marked suspicious (~all).",
            )
        )
    elif last.startswith("redirect="):
        results.append(
            finding(
                "SPF ending",
                PASS,
                f"Uses {last}; the -all/~all ending comes from that record.",
                "redirect= hands the whole SPF policy to another record, usually the email provider's.",
            )
        )
    elif last == "+all":
        results.append(
            finding(
                "SPF ending",
                FAIL,
                "Ends in +all, which allows ANY server to send as this domain.",
                "+all makes SPF useless: it approves every spoofer on the internet.",
                "Change +all to ~all (or -all once DMARC reports confirm all senders are listed).",
            )
        )
    else:
        results.append(
            finding(
                "SPF ending",
                WARN,
                f"Ends in '{last}' instead of -all or ~all.",
                "Without a strict ending, receivers aren't told what to do with mail from unlisted servers.",
                "End the record with ~all (or -all once you're confident every sender is listed).",
            )
        )

    lookups = count_lookups(domain)
    if lookups > 10:
        status, fix = (
            FAIL,
            "Remove unused include: entries or flatten the record so it needs 10 or fewer lookups.",
        )
    elif lookups >= 8:
        status, fix = (
            WARN,
            "You're close to the limit; adding one more service could break SPF. Remove unused include: entries.",
        )
    else:
        status, fix = PASS, ""

    results.append(
        finding(
            "SPF DNS lookups",
            status,
            f"{lookups} of 10 allowed DNS lookups used.",
            "Receivers stop after 10 lookups; past that, SPF fails and legitimate mail can land in spam.",
            fix,
        )
    )
    return results


def parse_tags(record):
    """Turn 'v=DMARC1; p=none; rua=mailto:x@y.com' into a dictionary."""
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            key, value = part.split("=", 1)
            tags[key.strip().lower()] = value.strip()
    return tags


def check_dmarc(domain):
    """Check 3: DMARC present, policy, rua reporting address."""
    txt = get_txt(f"_dmarc.{domain}")
    if txt is None:
        return [
            finding(
                "DMARC record",
                WARN,
                "DMARC lookup failed (DNS error or timeout).",
                "The check couldn't finish, so DMARC is unverified.",
                "Re-run the check. If it keeps failing, look at the domain's DNS hosting.",
            )
        ]
    records = [t for t in txt if t.lower().startswith("v=dmarc1")]
    if not records:
        return [
            finding(
                "DMARC record",
                FAIL,
                f"No DMARC record at _dmarc.{domain}.",
                "DMARC tells receivers what to do when mail fails SPF/DKIM. Without it, spoofed mail using this domain usually gets delivered.",
                f"Add a TXT record at _dmarc.{domain}: v=DMARC1; p=none; rua=mailto:dmarc@{domain} (start with p=none, move to quarantine after reviewing reports).",
            )
        ]
    if len(records) > 1:
        return [
            finding(
                "DMARC record",
                FAIL,
                f"{len(records)} DMARC records found (only one is allowed).",
                "With more than one record, receivers ignore DMARC entirely.",
                "Delete the extra so only one v=DMARC1 record remains.",
            )
        ]

    tags = parse_tags(records[0])
    results = [
        finding(
            "DMARC record",
            PASS,
            f"One DMARC record: {records[0]}",
            "DMARC ties SPF and DKIM together and tells receivers how to handle failures.",
        )
    ]

    policy = tags.get("p", "").lower()
    if policy in ("quarantine", "reject"):
        results.append(
            finding(
                "DMARC policy",
                PASS,
                f"Policy is p={policy}.",
                "Mail that fails checks goes to spam (quarantine) or is refused (reject), so spoofing is blocked.",
            )
        )
    elif policy == "none":
        results.append(
            finding(
                "DMARC policy",
                WARN,
                "Policy is p=none (monitoring only).",
                "p=none collects reports but still delivers spoofed mail. It's a starting point, not protection.",
                "After 2-4 weeks of clean reports, change to p=quarantine, then p=reject.",
            )
        )
    else:
        results.append(
            finding(
                "DMARC policy",
                FAIL,
                "No valid p= policy in the record.",
                "Without a valid policy tag, receivers may ignore the whole record.",
                "Add p=none, p=quarantine or p=reject to the record.",
            )
        )

    rua = tags.get("rua", "")
    if rua:
        results.append(
            finding(
                "DMARC reporting",
                PASS,
                f"Aggregate reports go to: {rua}",
                "Reports show who is sending mail as this domain, which is how you spot spoofing and forgotten senders.",
            )
        )
    else:
        results.append(
            finding(
                "DMARC reporting",
                WARN,
                "No rua= reporting address.",
                "Without reports you can't see who is sending as this domain, so you can't safely tighten the policy.",
                f"Add rua=mailto:dmarc@{domain} (or a free DMARC report service address) to the record.",
            )
        )
    return results


def check_dkim(domain):
    """Check 4: look for DKIM keys at common selectors."""
    found = []
    failed = 0
    for selector in DKIM_SELECTORS:
        txt = get_txt(f"{selector}._domainkey.{domain}")
        if txt is None:
            failed += 1
        if not txt:
            continue
        for record in txt:
            if parse_tags(record).get("p"):
                found.append(selector)
                break

    if found:
        return [
            finding(
                "DKIM key",
                PASS,
                "DKIM key published at selector(s): " + ", ".join(found),
                "DKIM signs outgoing mail so receivers can prove it really came from this domain and wasn't changed.",
            )
        ]
    if failed == len(DKIM_SELECTORS):
        return [
            finding(
                "DKIM key",
                WARN,
                "DKIM lookups failed (DNS error or timeout).",
                "The check couldn't finish, so DKIM is unverified.",
                "Re-run the check. If it keeps failing, look at the domain's DNS hosting.",
            )
        ]
    return [
        finding(
            "DKIM key",
            WARN,
            "No DKIM key found at common selectors (" + ", ".join(DKIM_SELECTORS) + ").",
            "Without DKIM, DMARC relies on SPF alone, and forwarded mail often fails. Some providers use custom selector names, so this needs a manual check.",
            "In the mail admin console, generate a DKIM key, publish it in DNS, and turn on signing (see Manual checks).",
        )
    ]


def check_https(domain):
    """Check 5a: does http:// redirect to https://?"""
    try:
        response = requests.get(
            f"http://{domain}",
            timeout=10,
            allow_redirects=True,
            headers={"User-Agent": USER_AGENT},
        )
    except requests.exceptions.RequestException as error:
        return [
            finding(
                "HTTPS redirect",
                WARN,
                f"Couldn't load http://{domain} ({error.__class__.__name__}).",
                "The website didn't answer, so the redirect is unverified.",
                "Confirm the site is online. If the domain has no website, note that in the report.",
            )
        ]
    final_host = urlparse(response.url).hostname or ""
    if final_host not in (domain, f"www.{domain}"):
        return [
            finding(
                "HTTPS redirect",
                WARN,
                f"http://{domain} ends up on a different site: {response.url}",
                "The domain forwards visitors elsewhere (a parked page, an old site or a booking platform), so its own website couldn't be checked.",
                "Confirm with the client that this redirect is intended.",
            )
        ]
    if response.url.startswith("https://"):
        return [
            finding(
                "HTTPS redirect",
                PASS,
                f"http://{domain} redirects to {response.url}",
                "Visitors who type the plain address still end up on the encrypted site.",
            )
        ]
    return [
        finding(
            "HTTPS redirect",
            FAIL,
            f"http://{domain} stays on plain HTTP ({response.url}).",
            "Visitors (and anything they type into forms) travel unencrypted and can be read or changed on public Wi-Fi.",
            "Turn on 'Force HTTPS' / 'Always use HTTPS' in the website builder, host or Cloudflare.",
        )
    ]


def check_certificate(domain):
    """Check 5b: is the certificate valid, and how many days until it expires?"""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as tls:
                cert = tls.getpeercert()
    except ssl.SSLCertVerificationError as error:
        return [
            finding(
                "TLS certificate",
                FAIL,
                f"Certificate is not valid: {error.verify_message}.",
                "Browsers show a full-page security warning, and most visitors leave.",
                "Reissue the certificate for this exact domain (most hosts do this free with Let's Encrypt).",
            )
        ]
    except (OSError, ssl.SSLError) as error:
        return [
            finding(
                "TLS certificate",
                WARN,
                f"Couldn't connect on port 443 ({error.__class__.__name__}).",
                "TLS certificate couldn't be checked.",
                "Confirm the site is online and serves HTTPS.",
            )
        ]

    expires = ssl.cert_time_to_seconds(cert["notAfter"])
    days = int((expires - time.time()) / 86400)
    if days <= 0:
        status, fix = FAIL, "Renew the certificate now."
    elif days < 14:
        status, fix = (
            WARN,
            "Renew soon, and check why auto-renewal hasn't run (it normally renews with ~30 days left).",
        )
    else:
        status, fix = PASS, ""
    return [
        finding(
            "TLS certificate",
            status,
            f"Certificate expires in {days} days ({cert['notAfter']}).",
            "An expired certificate takes the site offline in practice: browsers block it with a warning.",
            fix,
        )
    ]


HEADERS_TO_CHECK = {
    "X-Content-Type-Options": "stops browsers from guessing file types (blocks some script tricks)",
    "X-Frame-Options": "stops other sites from loading this one in a hidden frame (clickjacking)",
    "Content-Security-Policy": "limits where scripts can load from (reduces damage from injected code)",
    "Referrer-Policy": "limits what page addresses leak to other sites",
}


def check_headers(domain):
    """Check 5c: HSTS and the main security headers on the HTTPS homepage."""
    try:
        response = requests.get(f"https://{domain}", timeout=10, headers={"User-Agent": USER_AGENT})
    except requests.exceptions.RequestException as error:
        return [
            finding(
                "Security headers",
                WARN,
                f"Couldn't load https://{domain} ({error.__class__.__name__}).",
                "Headers couldn't be checked.",
                "Confirm the site loads over HTTPS.",
            )
        ]

    results = []
    if response.status_code >= 400:
        results.append(
            finding(
                "Website response",
                INFO,
                f"The site answered with HTTP {response.status_code} (it may block automated checks).",
                "The headers below may come from an error or bot-check page, not the real site.",
                "Confirm the headers in a browser (Developer Tools, Network tab).",
            )
        )
    hsts = response.headers.get("Strict-Transport-Security", "")
    if not hsts:
        results.append(
            finding(
                "HSTS",
                WARN,
                "No Strict-Transport-Security header.",
                "HSTS tells browsers to always use HTTPS for this site, even if someone tries to downgrade the connection.",
                "Enable HSTS in the host/Cloudflare settings (start with max-age=15552000, 180 days).",
            )
        )
    else:
        max_age_text = parse_tags(hsts).get("max-age", "0").strip('"')
        max_age = int(max_age_text) if max_age_text.isdigit() else 0
        if max_age >= 15552000:
            results.append(
                finding(
                    "HSTS",
                    PASS,
                    f"HSTS enabled: {hsts}",
                    "Browsers will refuse to load this site without HTTPS.",
                )
            )
        else:
            results.append(
                finding(
                    "HSTS",
                    WARN,
                    f"HSTS max-age is short ({max_age} seconds): {hsts}",
                    "A short max-age means browsers forget the HTTPS-only rule quickly.",
                    "Raise max-age to at least 15552000 (180 days).",
                )
            )

    missing = [name for name in HEADERS_TO_CHECK if name not in response.headers]
    if not missing:
        results.append(
            finding(
                "Security headers",
                PASS,
                "All main security headers present.",
                "These headers switch on browser protections for visitors.",
            )
        )
    else:
        reasons = "; ".join(f"{name} {HEADERS_TO_CHECK[name]}" for name in missing)
        results.append(
            finding(
                "Security headers",
                WARN,
                "Missing: " + ", ".join(missing),
                "Each header switches on a free browser protection: " + reasons + ".",
                "Add them in the host, Cloudflare (Transform Rules) or website-builder settings. Test the site afterwards, especially after adding Content-Security-Policy.",
            )
        )
    return results


def registrar_name(data):
    """Find the registrar's name inside an RDAP answer."""
    for entity in data.get("entities", []):
        if "registrar" in entity.get("roles", []):
            vcard = entity.get("vcardArray", ["vcard", []])[1]
            for item in vcard:
                if len(item) > 3 and item[0] == "fn":
                    return item[3]
    return "Unknown"


def check_rdap(domain):
    """Check 6: registrar, domain expiry and transfer lock via RDAP."""
    try:
        response = requests.get(
            f"https://rdap.org/domain/{domain}",
            timeout=15,
            headers={"User-Agent": USER_AGENT},
        )
        response.raise_for_status()
        data = response.json()
        return parse_rdap(data)
    except (requests.exceptions.RequestException, ValueError, KeyError, IndexError, TypeError, AttributeError) as error:
        return [
            finding(
                "Domain registration",
                INFO,
                f"RDAP lookup skipped ({error.__class__.__name__}).",
                "Registrar and expiry couldn't be read automatically for this domain.",
                "Check the expiry date and lock status in the registrar account (see Manual checks).",
            )
        ]


def parse_rdap(data):
    """Turn an RDAP answer into findings. Raises an error if the data is in an odd shape."""

    results = [
        finding(
            "Registrar",
            INFO,
            f"{registrar_name(data)}",
            "This is where the domain's lock, auto-renew and account security are managed.",
        )
    ]

    expiry = None
    for event in data.get("events", []):
        if event.get("eventAction") == "expiration":
            expiry = datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=timezone.utc)
    if expiry is None:
        results.append(
            finding(
                "Domain expiry",
                INFO,
                "Registry didn't publish an expiry date.",
                "Expiry couldn't be checked automatically.",
                "Check the expiry date and auto-renew in the registrar account.",
            )
        )
    else:
        days = (expiry - datetime.now(timezone.utc)).days
        if days <= 0:
            (
                status,
                fix,
            ) = (
                FAIL,
                "Renew the domain immediately before someone else can register it.",
            )
        elif days < 60:
            status, fix = (
                WARN,
                "Renew now or confirm auto-renew is on with a valid payment card.",
            )
        else:
            status, fix = PASS, ""
        results.append(
            finding(
                "Domain expiry",
                status,
                f"Domain expires in {days} days ({expiry.date().isoformat()}).",
                "An expired domain takes down the website AND email, and can be bought by someone else.",
                fix,
            )
        )
    statuses = [s.lower().replace(" ", "") for s in data.get("status", [])]
    if "clienttransferprohibited" in statuses or "servertransferprohibited" in statuses:
        results.append(
            finding(
                "Transfer lock",
                PASS,
                "Registrar transfer lock is on.",
                "The lock blocks anyone from moving the domain to another registrar without unlocking it first.",
            )
        )
    else:
        results.append(
            finding(
                "Transfer lock",
                WARN,
                "Registrar transfer lock is off.",
                "Without the lock, someone who gets into the registrar account or email can move the domain away quickly.",
                "Turn on Domain Lock / Registrar Lock in the registrar account.",
            )
        )
    return results


CHECK_WEIGHTS = {
    "MX records": 10,
    "SPF record": 15,
    "SPF ending": 5,
    "SPF DNS lookups": 5,
    "DMARC record": 15,
    "DMARC policy": 10,
    "DMARC reporting": 5,
    "DKIM key": 10,
    "HTTPS redirect": 10,
    "TLS certificate": 15,
    "HSTS": 5,
    "Security headers": 5,
    "Domain expiry": 15,
    "Transfer lock": 5,
}


def score_findings(findings):
    """Start at 100. A FAIL costs the check's full weight, a WARN costs half"""
    penalty = 0
    for f in findings:
        weight = CHECK_WEIGHTS.get(f["check"], 5)
        if f["status"] == FAIL:
            penalty += weight
        elif f["status"] == WARN:
            penalty += weight / 2
    return max(0, round(100 - penalty))


def score_label(score):
    """Turn the number into words a client understands."""
    if score >= 90:
        return "Strong"
    if score >= 75:
        return "Good, with a few gaps"
    if score >= 50:
        return "Needs attention"
    return "At risk"


MANUAL_CHECKS = [
    "Registrar account has MFA turned on (an authenticator app, not SMS).",
    "Domain auto-renew is on, and the payment card on file isn't expired.",
    "Registrar lock is on (confirm in the account, even if the check above passed).",
    "DKIM signing is turned ON in the mail admin console (Google Admin, Microsoft 365, Zoho), not just published in DNS.",
    "MFA is on for every admin account: email admin, website builder, hosting, DNS/Cloudflare.",
    "The domain is registered in the client's own account and name, not the web designer's or a former employee's.",
]


REFERENCE_DOC = os.path.join(BASE_DIR, "templates", "sekure-reference.docx")
PAGE_BREAK = '```{=openxml}\n<w:p><w:r><w:br w:type="page"/></w:r></w:p>\n```'


def priority(f):
    """Sort key: FAILs before WARNs, then heavier checks first."""
    return (0 if f["status"] == FAIL else 1, -CHECK_WEIGHTS.get(f["check"], 5))


def md_safe(text):
    """Escape Markdown characters so DNS/website text can't add links, formatting or raw Word XML."""
    for ch in "\\`*_{}[]<>#+!|$~^":
        text = text.replace(ch, "\\" + ch)
    return text.replace("\n", " ")


def spoof_section(image_path, case):
    """Markdown lines for the 'What your current settings allow' section."""
    return [
        "# What your current settings allow",
        "",
        f"![Illustration only: a fake email using your domain. Not a real email.]({image_path}){{ width=100% }}",
        "",
        SPOOF_INTRO[case] + " "
        "A scammer could send an email showing your real address, like the illustration above, "
        "and ask your customers or clients to pay into a new bank account. "
        "The fix is covered under Recommended fixes: turn on DKIM, then move DMARC to quarantine or reject.",
        "",
        PAGE_BREAK,
        "",
    ]
    
    
def status_tag(status, brackets=False):
    """Wrap a status word in a Pandoc span so the template's StatusWARN/StatusINFO/... style colors it."""
    text = f"\\[{status}\\]" if brackets else status
    return f'[{text}]{{custom-style="Status{status}"}}'


def build_client_markdown(domain, findings, image_path=None, case=None):
    """Build the client-facing report: cover, summary, table, fixes, checklist."""
    score = score_findings(findings)
    problems = sorted([f for f in findings if f["status"] in (FAIL, WARN)], key=priority)
    fails = sum(1 for f in problems if f["status"] == FAIL)

    lines = [
        "---",
        'title: "Website & Email Security Check"',
        f'subtitle: "{domain}"',
        'author: "Sekure IT"',
        f'date: "{date.today().strftime("%B %-d, %Y")}"',
        "---",
        "",
        "Scope: passive, public lookups only (DNS, the public website, and registry data). "
        "This is a hygiene review, not a penetration test.",
        "",
        PAGE_BREAK,
        "",
        "# Executive summary",
        "",
        f"**Overall score: {score}/100 ({score_label(score)})**",
        "",
    ]
    if not problems:
        lines.append("No problems were found in the automated checks. Please still review the manual checks below.")
    else:
        urgent = f"{fails} of them should be fixed first." if fails else "None are critical failures, but they're worth fixing."
        shown = problems[:3]
        if len(problems) > len(shown):
            lead = f"Here are the top {len(shown)}. The full list is under Recommended fixes."
        else:
            lead = "Here they are:"
        lines.append(f"We found {len(problems)} item(s) to improve. {urgent} {lead}")
        lines.append("")
        for f in shown:
            lines.append(f"1. **{f['check']}:** {md_safe(f['fix'])}")
    lines += [
        "",
        "The score is a quick guide based on this check's findings. It is not a security rating or a guarantee.",
        "",
    ]
    if image_path:
        lines += spoof_section(image_path, case)
    lines += [
        "# Findings",
        "",
        "| Status | Check | Result |",
        "|:--|:----|:----------|",
    ]
    for f in findings:
        lines.append(f"| {status_tag(f['status'])} | {md_safe(f['check'])} | {md_safe(f['detail'])} |")

    lines += ["", "# Recommended fixes", ""]
    if not problems:
        lines.append("No fixes needed from the automated checks.")
    for f in problems:
        lines += [
            f"## {status_tag(f['status'], brackets=True)} {f['check']}",
            "",
            f"**What we found:** {md_safe(f['detail'])}",
            "",
            f"**Why it matters:** {md_safe(f['why'])}",
            "",
            f"**How to fix it:** {md_safe(f['fix'])}",
            "",
        ]

    lines += ["# Manual checks", "", "These can't be verified from public lookups. We'll confirm them with you:", ""]
    for item in MANUAL_CHECKS:
        lines.append(f"- [ ] {item}")
    lines.append("")
    return "\n".join(lines)


def save_docx(domain, findings, scenario="invoice"):
    """Convert the client report to .docx with Pandoc. Returns the path, or None if it failed."""
    case = dmarc_spoof_case(findings)
    image_path = make_spoof_illustration(domain, case, scenario) if case else None
    os.makedirs(REPORTS_DIR, exist_ok=True)
    path = os.path.join(REPORTS_DIR, f"{domain}_{date.today().isoformat()}.docx")
    command = ["pandoc", "--from", "markdown", "--output", path]
    if os.path.exists(REFERENCE_DOC):
        command += ["--reference-doc", REFERENCE_DOC]
    else:
        print(f"Note: {REFERENCE_DOC} not found, so the .docx uses Pandoc's default styles.")
    try:
        subprocess.run(command, input=build_client_markdown(domain, findings, image_path, case), text=True, check=True)
    except FileNotFoundError:
        print("Pandoc isn't installed. Run: sudo apt install pandoc")
        return None
    except subprocess.CalledProcessError as error:
        print(f"Pandoc failed (exit code {error.returncode}).")
        return None
    return path


def build_report(domain, findings):
    """Turn the list of findings into a Markdown report."""
    counts = {s: sum(1 for f in findings if f["status"] == s) for s in (PASS, WARN, FAIL, INFO)}
    score = score_findings(findings)
    lines = [
        f"# W1 Website & Email Security Check: {domain}",
        "",
        f"Date: {date.today().isoformat()}  ",
        "Prepared by: Sekure IT  ",
        "Scope: passive, public lookups only. This is not a penetration test.",
        "",
        "## Summary",
        "",
        f"**Score: {score}/100 ({score_label(score)})**",
        "",
        f"{counts[FAIL]} FAIL, {counts[WARN]} WARN, {counts[PASS]} PASS, {counts[INFO]} INFO. "
        "Fix FAIL items first, then WARN items.",
        "",
        "The score is a quick guide based on this check's findings. It is not a security rating or a guarantee.",
        "",
        "## Findings",
        "",
    ]
    for f in findings:
        lines.append(f"### [{f['status']}] {f['check']}")
        lines.append("")
        lines.append(f"- **Result:** {f['detail']}")
        lines.append(f"- **Why it matters:** {f['why']}")
        if f["fix"]:
            lines.append(f"- **Fix:** {f['fix']}")
        lines.append("")

    lines.append("## Manual checks")
    lines.append("")
    lines.append("These can't be verified from public lookups. Confirm each one with the client:")
    lines.append("")
    for item in MANUAL_CHECKS:
        lines.append(f"- [ ] {item}")
    lines.append("")
    return "\n".join(lines)


def run_checks(domain):
    """Run every check on one domain and return all findings."""
    findings = []
    findings += check_mx(domain)
    findings += check_spf(domain)
    findings += check_dmarc(domain)
    findings += check_dkim(domain)
    findings += check_https(domain)
    findings += check_certificate(domain)
    findings += check_headers(domain)
    findings += check_rdap(domain)
    return findings


def save_report(domain, findings):
    """Write the Markdown report and return its path."""
    report = build_report(domain, findings)
    os.makedirs(REPORTS_DIR, exist_ok=True)
    path = os.path.join(REPORTS_DIR, f"{domain}_{date.today().isoformat()}.md")
    with open(path, "w", encoding="utf-8") as file:
        file.write(report)
    return path


BULK_DELAY_SECONDS = 2


def read_domains(path):
    """Read one domain per line. Skip blank lines, # comments, junk and duplicates."""
    domains = []
    with open(path, encoding="utf-8-sig") as file:
        for number, line in enumerate(file, start=1):
            domain = clean_domain(line)
            if not domain:
                continue
            if not is_valid_domain(domain):
                print(f"  Skipping line {number}: {line.strip()!r} doesn't look like a domain.")
                continue
            if domain not in domains:
                domains.append(domain)
    return domains


def check_one(domain, make_docx, scenario="invoice"):
    """Check one domain, save its reports, and return a summary row for the CSV."""
    findings = run_checks(domain)
    report_path = save_report(domain, findings)
    docx_path = save_docx(domain, findings, scenario) if make_docx else None
    score = score_findings(findings)
    problems = sorted([f for f in findings if f["status"] in (FAIL, WARN)], key=priority)
    return {
        "domain": domain,
        "score": score,
        "rating": score_label(score),
        "fail": sum(1 for f in findings if f["status"] == FAIL),
        "warn": sum(1 for f in findings if f["status"] == WARN),
        "top_issue": problems[0]["check"] if problems else "",
        "report": report_path,
        "docx": docx_path or "",
    }


SUMMARY_FIELDS = ["domain", "score", "rating", "fail", "warn", "top_issue", "report", "docx"]


def write_summary(rows):
    """Write one CSV row per domain and return the CSV path."""
    os.makedirs(REPORTS_DIR, exist_ok=True)
    path = os.path.join(REPORTS_DIR, f"summary_{date.today().isoformat()}.csv")
    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=SUMMARY_FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    return path


def run_bulk(path, make_docx, scenario="invoice"):
    """Check every domain in a file, then write the summary CSV."""
    try:
        domains = read_domains(path)
    except FileNotFoundError:
        print(f"Can't find {path}. Check the file name (ls shows what's in this folder).")
        return
    except UnicodeDecodeError:
        print(f"{path} isn't UTF-8 text. Re-save it as UTF-8 (in Notepad: Save As, Encoding: UTF-8).")
        return
    if not domains:
        print(f"No domains found in {path}.")
        return
    print(f"{len(domains)} domain(s) in {path}:")
    for domain in domains:
        print(f"  - {domain}")
    try:
        answer = input("Type YES to confirm you have written authorization for every domain above: ")
    except EOFError:
        answer = ""
    if answer.strip() != "YES":
        print("Stopped. Nothing was checked.")
        return

    rows = []
    try:
        for number, domain in enumerate(domains, start=1):
            print(f"[{number}/{len(domains)}] Checking {domain} ...")
            if not network_ok():
                print("  Lost the internet connection. Stopping so no report is based on failed lookups.")
                break
            try:
                row = check_one(domain, make_docx, scenario)
            except Exception as error:
                print(f"  Error: {error.__class__.__name__}: {error}")
                row = {"domain": domain, "rating": f"ERROR: {error.__class__.__name__}"}
            else:
                print(f"  Score: {row['score']}/100 ({row['rating']})")
            rows.append(row)
            if number < len(domains):
                time.sleep(BULK_DELAY_SECONDS)
    except KeyboardInterrupt:
        print("\nStopped by you (Ctrl+C). Saving what was checked so far.")

    if rows:
        print(f"\nSummary saved to {write_summary(rows)}")


def main():
    parser = argparse.ArgumentParser(description="Sekure IT W1 Website & Email Security Check")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("domain", nargs="?", help="Domain to check, e.g. example.com")
    target.add_argument("--file", help="Text file with one domain per line (bulk mode)")
    parser.add_argument("--docx", action="store_true", help="Also create a client .docx report (needs Pandoc)")
    parser.add_argument(
        "--scenario",
        choices=sorted(SCENARIOS),
        default="invoice",
        help="Example scam shown in the .docx illustration (default: invoice)",
    )
    args = parser.parse_args()

    if args.file:
        run_bulk(args.file, args.docx, args.scenario)
        return

    domain = clean_domain(args.domain)
    if not is_valid_domain(domain):
        print(f"{args.domain!r} doesn't look like a domain name (example: acmelaw.com).")
        return
    if not network_ok():
        print("No internet or DNS right now. Not running, so you don't get a report full of failed lookups.")
        return
    print(f"Checking {domain} ...")

    findings = run_checks(domain)
    path = save_report(domain, findings)

    for f in findings:
        print(f"[{f['status']}] {f['check']}: {f['detail']}")
    score = score_findings(findings)
    print(f"\nScore: {score}/100 ({score_label(score)})")
    print(f"Report saved to {path}")
    if args.docx:
        docx_path = save_docx(domain, findings, args.scenario)
        if docx_path:
            print(f"Client report saved to {docx_path}")


if __name__ == "__main__":
    main()
