#!/usr/bin/env python3
"""Passive safety check of a small organisation's public website.

Run it only on a website you own, or one whose owner has asked you to check it.
It visits the home page the way a visitor would, looks up public DNS records and
opens a few TLS connections. It never logs in, fills a form, guesses passwords,
scans ports or downloads the documents a site links to.

Usage: python3 check.py example.org
"""
import argparse
import datetime as dt
import http.client
import json
import re
import socket
import ssl
import sys
import warnings
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

BROWSER = "Mozilla/5.0 (compatible; coop-website-check/1.0)"
# Some attacks show spam only to search engines, so the home page is read a second time like this.
SEARCH = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"

SPAM_HOST = re.compile(r"togel|gacor|casino|sbobet|judi(?!c)|maxwin|slot\d|\dslot|slot(?:online|gacor)|situs|jackpot", re.I)
SPAM_TEXT = re.compile(r"\b(online casino|togel|slot gacor|judi online|situs (?:slot|judi|togel)|sbobet|viagra|cialis|betting tips)\b", re.I)
HIDDEN_BLOCK = re.compile(
    r"""(?is)<(div|span|p|ul)\b[^>]*style=["'][^"']*(?:(?:left|top|text-indent|margin-left)\s*:\s*-\d{3,}"""
    r"""|font-size\s*:\s*0(?:px)?\s*[;"']|display\s*:\s*none|visibility\s*:\s*hidden)[^>]*>(.*?)</\1>""")
PEOPLE_LIST = re.compile(r"voters?\b|electoral|defaulter|\b(?:members?|share.?holders?|borrowers?)\b.{0,20}\blist\b|\blist\b.{0,20}\b(?:members?|share.?holders?|borrowers?)\b", re.I)
DOCUMENT = re.compile(r"\.(pdf|xlsx?|docx?|csv)($|\?|#)", re.I)

HEADERS = {
    "strict-transport-security": "tells browsers to use only the secure (https) address",
    "content-security-policy": "limits which scripts may run on the page",
    "x-content-type-options": "stops browsers guessing file types",
    "x-frame-options": "stops other sites showing yours inside theirs",
    "referrer-policy": "limits what other sites learn about your visitors",
}


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.generator = [], ""
        self._href, self._text = None, []

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        if tag == "a":
            self._href, self._text = a.get("href"), []
        elif tag == "meta" and a.get("name", "").lower() == "generator":
            self.generator = a.get("content", "")

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href:
            self.links.append((self._href, " ".join(self._text).strip()))
            self._href = None


def parse(base, body):
    p = Links()
    p.feed(body)
    links = []
    for href, text in p.links:
        try:
            links.append((urllib.parse.urljoin(base, href), text))
        except ValueError:
            pass
    return links, p.generator


def host_of(url):
    try:
        return (urllib.parse.urlparse(url).hostname or "").lower().removeprefix("www.")
    except ValueError:
        return ""


def same_site(host, own):
    """own is one domain, or several when the site has moved from one address to another."""
    return any(host == o or host.endswith("." + o) for o in ([own] if isinstance(own, str) else own))


ERRORS = (OSError, ValueError, http.client.HTTPException)


def spam_findings(url, body, own):
    """Gambling or spam links planted in a page, including ones hidden from visitors."""
    outside = lambda u: host_of(u) and not same_site(host_of(u), own)
    links, _ = parse(url, body)
    spam = {host_of(u) for u, t in links if outside(u) and (SPAM_HOST.search(host_of(u)) or SPAM_TEXT.search(t))}
    hidden = set()
    for block in HIDDEN_BLOCK.finditer(body):
        hidden |= {host_of(u) for u, _ in parse(url, block.group(2))[0] if outside(u)}
    show = lambda hs: ", ".join(h.replace(".", "[.]") for h in sorted(hs)[:8])
    out = []
    if spam:
        out.append(("High", f"Gambling or spam links to {len(spam)} outside website(s): {show(spam)}. "
                    "Do not visit them. Ask your web vendor how they got there."))
    elif hidden:
        out.append(("Check", f"Hidden links to {len(hidden)} outside website(s): {show(hidden)}. "
                    "Menus can be hidden for good reasons, so confirm you put these there."))
    if not spam and SPAM_TEXT.search(re.sub(r"(?s)<[^>]+>", " ", body)):
        out.append(("Check", "The page text contains words usual in injected spam."))
    return out


def page_findings(url, body, headers, cookies):
    out = []
    low = {k.lower(): v for k, v in headers.items()}
    framed = "frame-ancestors" in low.get("content-security-policy", "")
    missing = [f"{h} ({why})" for h, why in HEADERS.items() if h not in low and not (framed and h == "x-frame-options")]
    if missing:
        out.append(("Low", "Missing protective headers: " + "; ".join(missing) + "."))
    for h in ("server", "x-powered-by"):
        if re.search(r"\d+\.\d+", low.get(h, "")):
            out.append(("Low", f"The {h} header shows a software version ({low[h]}). Hide it and keep the software updated."))
    for c in cookies:
        attrs = [a.strip().lower() for a in c.split(";")[1:]]
        lacking = [n for n, key in (("Secure", "secure"), ("HttpOnly", "httponly")) if key not in attrs]
        if lacking:
            out.append(("Low", f"Cookie {c.split('=')[0]} is set without {' and '.join(lacking)}."))
    links, generator = parse(url, body)
    if re.search(r"\d+\.\d+", generator):
        out.append(("Low", f"The page names the software and version it runs on ({generator})."))
    lists = sorted({u for u, t in links if DOCUMENT.search(u)
                    and PEOPLE_LIST.search(re.sub(r"[-_/.]|%20", " ", f"{u} {t}"))})
    for u in lists[:5]:
        out.append(("Check", f"A linked document looks like a list of people: {u}. Open it and see whether it "
                    "shows phone numbers, addresses or account details that need not be public."))
    if re.search(r"(?i)<title>\s*Index of /", body):
        out.append(("Medium", "Anyone can see the list of files in this folder."))
    return out


def get(url, agent=BROWSER, referer=None, limit=1_500_000):
    req = urllib.request.Request(url, headers={"User-Agent": agent, **({"Referer": referer} if referer else {})})
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.geturl(), r.read(limit).decode("utf-8", "replace"), dict(r.headers), r.headers.get_all("Set-Cookie") or []


def certificate(host):
    """Findings, and whether a secure connection could be tried at all."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=15) as s, ctx.wrap_socket(s, server_hostname=host) as t:
            ends = dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(t.getpeercert()["notAfter"]), dt.timezone.utc)
    except ssl.SSLCertVerificationError as e:
        return [("High", f"This computer did not accept the certificate: {e.verify_message}. Open the site in a browser. "
                 "If the browser warns too, renew or repair the certificate now. If not, ask your host to send the full certificate chain.")], True
    except ERRORS as e:
        return [], False
    days = (ends - dt.datetime.now(dt.timezone.utc)).days
    return ([("Medium", f"The certificate runs out in {days} days. Renew it.")] if days < 21 else []), True


def old_tls(host):
    found = []
    warnings.simplefilter("ignore", DeprecationWarning)
    for name, version in (("TLS 1.0", "TLSv1"), ("TLS 1.1", "TLSv1_1")):
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            ctx.set_ciphers("ALL:@SECLEVEL=0")
            ctx.minimum_version = ctx.maximum_version = getattr(ssl.TLSVersion, version)
            with socket.create_connection((host, 443), timeout=15) as s, ctx.wrap_socket(s, server_hostname=host):
                found.append(name)
        except ERRORS:
            pass  # refused, or this computer cannot offer the old version
    return [("Medium", f"The server still accepts {' and '.join(found)}. Ask your host to turn them off.")] if found else []


def dns(name, rtype):
    """Records from a public DNS-over-HTTPS resolver, or None if the lookup failed."""
    q = urllib.parse.urlencode({"name": name, "type": rtype})
    try:
        _, body, _, _ = get("https://dns.google/resolve?" + q)
        data = json.loads(body)
    except ERRORS:
        return None
    if data.get("Status") not in (0, 3):
        return None
    want = {"TXT": 16, "MX": 15}[rtype]
    return [a["data"].strip('"') for a in data.get("Answer", []) if a["type"] == want]


def email_findings(domain, mx, txt, dmarc):
    if None in (mx, txt, dmarc):
        return [("Check", "Email records could not be looked up, so they were not judged.")]
    out = []
    if not any(t.lower().startswith("v=spf1") for t in txt):
        out.append(("Medium", f"No SPF record for {domain}. Others can more easily send mail in your name."))
    if any(re.search(r"(^|\s)\+all\b", t) for t in txt if t.lower().startswith("v=spf1")):
        out.append(("Medium", f"The SPF record for {domain} ends in +all, which lets anyone send mail in your name."))
    policy = next((t for t in dmarc if t.lower().startswith("v=dmarc1")), "")
    if not policy:
        out.append(("Medium", f"No DMARC record for {domain}. Receiving mail servers get no instruction to reject forged mail."))
    elif re.search(r"\bp\s*=\s*none", policy, re.I):
        out.append(("Low", "DMARC is set to p=none, which only watches. Move to quarantine or reject once your own mail passes."))
    return out


def security_txt(site):
    try:
        _, body, _, _ = get(f"https://{site}/.well-known/security.txt")
    except urllib.error.HTTPError as e:
        if e.code not in (404, 410):
            raise
        body = ""
    if re.search(r"(?im)^contact\s*:", body):
        return []
    return [("Low", "No security.txt file, so a person who finds a fault does not know whom to tell.")]


def review(domain):
    typed = domain.lower().removeprefix("www.")
    findings, not_done, final = [], [], ""
    try:
        final, _, _, _ = get(f"http://{domain}/")
        if not final.startswith("https://"):
            findings.append(("Medium", "The plain http address does not send visitors to https."))
    except ERRORS:
        not_done.append("redirect from http to https")
    cert, secure = certificate(domain)
    findings += cert
    if secure:
        findings += old_tls(domain)
    else:
        if final.startswith("http://"):
            findings.append(("High", "The site did not answer on https. Ask your host to set up a certificate."))
        not_done.append("certificate and old TLS versions (no secure connection)")
    try:
        url, body, headers, cookies = get(f"https://{domain}/")
    except ERRORS as e:
        not_done.append(f"home page, spam links, headers and security.txt (the page did not load: {e})")
    else:
        site = host_of(url) or typed
        own = {typed, site}
        findings += page_findings(url, body, headers, cookies) + spam_findings(url, body, own)
        try:
            as_url, as_search, _, _ = get(url, agent=SEARCH, referer="https://www.google.com/")
        except ERRORS:
            not_done.append("visit as a search engine")
        else:
            if not same_site(host_of(as_url), own):
                findings.append(("High", "A visitor who looks like a search engine is sent to another website: "
                                 f"{host_of(as_url).replace('.', '[.]')}. Do not visit it."))
            else:
                findings += [(lvl, "Seen only when visiting as a search engine. " + text)
                             for lvl, text in spam_findings(url, as_search, own) if (lvl, text) not in findings]
        try:
            findings += security_txt(domain)
        except ERRORS:
            not_done.append("security.txt")
    findings += email_findings(typed, dns(typed, "MX"), dns(typed, "TXT"), dns("_dmarc." + typed, "TXT"))
    order = {"High": 0, "Medium": 1, "Low": 2, "Check": 3}
    return sorted(findings, key=lambda f: order[f[0]]), not_done


def clean(text):
    """Text taken from a website must not be able to send control codes to the terminal."""
    return "".join(c for c in text if c.isprintable())


def domain_name(text):
    """The bare domain from what the user typed, or None."""
    try:
        host = urllib.parse.urlparse(text if "://" in text else "//" + text).hostname or ""
        host = host.rstrip(".").encode("idna").decode("ascii")
    except ValueError:
        return None
    return host if re.fullmatch(r"(?:[a-z0-9-]{1,63}\.)+[a-z0-9-]{2,63}", host) else None


def main():
    ap = argparse.ArgumentParser(description="Passive safety check of a website you own or may check.")
    ap.add_argument("domain", help="for example: example.org")
    domain = domain_name(ap.parse_args().domain.strip())
    if not domain:
        sys.exit("Give a domain name, for example example.org")
    try:
        socket.getaddrinfo(domain, 443)
    except OSError:
        sys.exit(f"Could not find {domain}. Check the spelling and your internet connection.")
    findings, not_done = review(domain)
    print(f"Website check of {domain}, {dt.date.today():%d %B %Y}\n")
    for level, text in findings:
        print(f"[{level}] {clean(text)}")
    if not findings:
        print("Nothing found by these checks. That does not mean the site is safe.")
    if not_done:
        print("\nNot checked: " + clean("; ".join(not_done)))
    print("\nThis looks only at what an ordinary visitor can see. It is not a security audit.")


if __name__ == "__main__":
    main()
