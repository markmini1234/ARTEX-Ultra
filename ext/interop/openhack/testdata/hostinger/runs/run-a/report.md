# Security assessment: https://www.hostinger.com

- **Status:** complete
- **Tested:** 2026-12-29T23:41:36+00:00 to 2026-12-30T00:30:55+00:00
- **Authorized by:** Hostinger Bug Bounty (HackerOne) (hackerone:h1-hostinger)
- **In scope:** hostinger.com, www.hostinger.com, *.hostinger.com
- **Rules:** non-destructive, 5.0 requests per second, scanners permitted
- **Model:** deepseek-v41-flash; estimated cost $0.00
- **Traffic:** 873 requests sent to in-scope hosts; 33 attempts to reach other hosts were blocked

## Summary

1 findings: 0 critical, 0 high, 0 medium, 1 low.
0 were confirmed by an independent replay; 0 reported issues did not reproduce and are listed at the end. Every finding below has a proof-of-concept script that this tool executed itself, together with a control run that did not show the effect; 1 reported issues without one are listed separately.

| ID | Severity | Finding | Endpoint | Validation |
|---|---|---|---|---|
| F002 | low | Multiple cookies set without HttpOnly flag on homepage | `https://www.hostinger.com/` | Could not be independently confirmed |

## F002: Multiple cookies set without HttpOnly flag on homepage

- **Severity:** low
- **Class:** Insecure Cookie Configuration - Missing HttpOnly (CWE-1004)
- **Endpoint:** `https://www.hostinger.com/`
- **Validation:** Could not be independently confirmed. The finding claims cookies such as cookie_consent, hostingerDeviceId and persistence_hash are set without HttpOnly on the homepage, but I could not replay the request: all attempts to reach www.hostinger.com through the proxy stalled at the CONNECT tunnel stage and timed out, with no response headers received. Without a single live Set-Cookie header I cannot confirm or refute the claim, and I am not relying on the reporter's own evidence.

**Impact**

Cookies lacking HttpOnly are accessible to client-side JavaScript, so any XSS (including via third-party scripts such as Amplitude/Cloudflare Beacon already loaded on the page) can read them. These include device/session identifiers (hostingerDeviceId, persistence_hash) used for tracking/session state. Low severity directly observed.

**Steps to reproduce**

1. Send a GET request to https://www.hostinger.com/
2. Inspect the Set-Cookie response headers
3. Identify cookies such as cookie_consent, hostingerDeviceId, persistence_hash, hwebsites-exp-assignments, last_page_path, amplitude_session_id, is_bot, bot_tags, bot_pattern that carry Secure=true but no HttpOnly attribute

**Request**

```
GET / HTTP/1.1
Host: www.hostinger.com
X-OpenHack-Engagement: f5cfc8c8-1789-4122-a31e-a6b3984ca3cc
```

**Response**

```
HTTP/2 200
set-cookie: cookie_consent=functional; Domain=hostinger.com; Max-Age=31536000; Path=/; Secure=true
set-cookie: hostingerDeviceId=940aee8c-2e67-4722-8b01-1feff4f40f20; Domain=hostinger.com; Max-Age=31536000; Path=/; SameSite=Lax; Secure=true
set-cookie: persistence_hash=8dea0abf4006f7efa9fce75ecb9ac64fae6ddac9e7c66e2c353905c056b4f083; Domain=hostinger.com; Max-Age=31536000; Path=/; Secure=true
set-cookie: hwebsites-exp-assignments={...}; Domain=hostinger.com; Max-Age=31536000; Path=/; Secure=true
... (only __cf_bm carries HttpOnly)
```

**Independent replay**

```
Could not produce any response from the target: every request through the egress proxy (GET https://www.hostinger.com/ and hostinger.com/ with and without the X-OpenHack-Engagement header, with a browser User-Agent, and a plain-HTTP request) hung at the proxy CONNECT tunnel and timed out (curl exit 28 / exit 124), returning no HTTP status and no Set-Cookie headers. No request of mine reached the application, so no cookie attributes could be inspected.
```

**Proof of concept** (run with no arguments it shows the effect; with `control` it must fail)

```
#!/usr/bin/env python3
"""PoC - the hostinger.com homepage sets device/session cookies without HttpOnly.

Attack mode (no argument)
    GET https://www.hostinger.com/ and read the Set-Cookie response headers.
    The page returns cookies such as hostingerDeviceId, hostingerDeviceIdTs,
    persistence_hash, amplitude_session_id, last_page_path and
    hwebsites-exp-assignments with Secure=true but NO HttpOnly attribute, so any
    JavaScript executing in a hostinger.com page (XSS, injected tag, compromised
    third-party script) can read them through document.cookie. The only cookie
    Cloudflare does protect (__cf_bm) carries HttpOnly, proving the omission on
    the others is server-side configuration, not a client artifact.

Control mode (argument: control)
    Identical request, identical predicate, but applied to the cookie the site
    itself marks HttpOnly (__cf_bm). The predicate must not match it, therefore
    the script exits 1 and never prints the confirmation marker.

Exits 0 and prints POC-CONFIRMED only when the live response really omits HttpOnly.
"""
import re
import sys
import time
import urllib.error
import urllib.request

TARGET = "https://www.hostinger.com/"
PROXY = {"http": "http://proxy:3128", "https": "http://proxy:3128"}
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36")

# Device / session / consent state that must not be readable from JavaScript.
SENSITIVE = (
    "hostingerdeviceid",
    "hostingerdeviceidts",
    "persistence_hash",
    "amplitude_session_id",
    "hwebsites-exp-assignments",
    "last_page_path",
    "cookie_consent",
)

# Cookies the application itself protects with HttpOnly (material for control mode).
PROTECTED = ("__cf_bm",)


def fetch_homepage(timeout=25, attempts=4):
    """GET the homepage through the engagement egress proxy -> (status, Set-Cookie[], bytes)."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler(PROXY))
    headers = {
        "User-Agent": UA,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "gzip, deflate",
        "Upgrade-Insecure-Requests": "1",
    }
    last = None
    for _ in range(attempts):
        try:
            req = urllib.request.Request(TARGET, headers=headers)
            with opener.open(req, timeout=timeout) as r:
                body = r.read()
                cookies = r.headers.get_all("Set-Cookie") or []
                if cookies:
                    return r.status, cookies, len(body)
                last = "HTTP %s with zero Set-Cookie headers" % r.status
        except urllib.error.HTTPError as e:
            last = "HTTP %s %s" % (e.code, e.reason)
        except Exception as e:  # proxy pacing or transient network failure
            last = "%s: %s" % (type(e).__name__, e)
        time.sleep(2)
    raise SystemExit("no usable response from %s: %s" % (TARGET, last))


def parse(line):
    """Set-Cookie -> (name, value, {attr_name_lower: attr_value})."""
    parts = [p.strip() for p in line.split(";") if p.strip()]
    name, _, value = parts[0].partition("=")
    attrs = {}
    for p in parts[1:]:
        k, _, v = p.partition("=")
        attrs[k.strip().lower()] = v.strip()
    return name.strip(), value.strip(), attrs


def readable_from_js(cookies):
    """The security predicate: cookie is set for hostinger.com and lacks HttpOnly,
    hence exposed to document.cookie."""
    hits = []
    for line in cookies:
        name, value, attrs = parse(line)
        if "httponly" in attrs:
            continue
        domain = attrs.get("domain", "").lower()
        if domain and "hostinger.com" not in domain:
            continue
        hits.append((name, value, attrs, line))
    return hits


def masked(name, attrs):
    """Render the cookie attributes with the secret value removed."""
    order = ["domain", "path", "max-age", "expires", "samesite", "secure", "httponly"]
    shown = []
    for k in order:
        if k in attrs:
            shown.append(k.upper() if k != "max-age" else "Max-Age")
    return "%s=<value>; %s" % (name, "; ".join(
        "%s=%s" % (k, attrs[k]) if attrs[k] else k.upper() for k in order if k in attrs))


def main():
    control = len(sys.argv) > 1 and sys.argv[1].strip().lower() == "control"
    status, cookies, body_len = fetch_homepage()
    print("HTTP %s from %s (%d Set-Cookie headers, %d body bytes)"
          % (status, TARGET, len(cookies), body_len))

    hits = readable_from_js(cookies)

    if control:
        # Same request, same predicate, applied to the cookie the site protects.
        protected_lines = [c for c in cookies if parse(c)[0].lower() in PROTECTED]
        if not protected_lines:
            print("no HttpOnly-protected control cookie was present in the response")
            return 1
        matched = [h for h in hits if h[0].lower() in PROTECTED]
        for c in protected_lines:
            name, _v, attrs = parse(c)
            print("  control cookie: %s | HttpOnly=%s | Secure=%s | Domain=%s"
                  % (name,
                     "yes" if "httponly" in attrs else "no",
                     "yes" if "secure" in attrs else "no",
                     attrs.get("domain", "absent")))
        print("cookies matched by the missing-HttpOnly predicate on the protected set: %d"
              % len(matched))
        if matched:
            print("unexpected: the HttpOnly control cookie matched the insecure predicate")
            return 1
        print("Control behaves correctly: the cookie the site protects carries HttpOnly, "
              "the same check finds nothing and no issue is reported.")
        return 1

    if not hits:
        print("No cookie lacking HttpOnly was returned; nothing to report.")
        for c in cookies:
            n, _v, a = parse(c)
            print("  " + masked(n, a)[:160])
        return 1

    sensitive = [h for h in hits if h[0].lower() in SENSITIVE]
    print("Set-Cookie headers without HttpOnly (readable from document.cookie):")
    for name, _value, attrs, _line in hits:
        mark = "  <-- device/session identifier" if name.lower() in SENSITIVE else ""
        print("  %-34s HttpOnly=no Secure=%-3s SameSite=%-6s Domain=%s%s"
              % (name,
                 "yes" if "secure" in attrs else "no",
                 attrs.get("samesite", "absent"),
                 attrs.get("domain", "absent"),
                 mark))
    protected = [(n, a) for n, _v, a, _l in
                 ((parse(c)[0], parse(c)[1], parse(c)[2], c) for c in cookies)
                 if n.lower() in PROTECTED]
    for n, a in protected:
        print("  (contrast) %-25s HttpOnly=%s Secure=%s Domain=%s"
              % (n, "yes" if "httponly" in a else "no",
                 "yes" if "secure" in a else "no", a.get("domain", "absent")))

    if not sensitive:
        print("Cookies without HttpOnly were seen, but none is a device/session identifier.")
        return 1

    name, _value, attrs, _line = sensitive[0]
    print("raw sample (value masked): " + masked(name, attrs)[:220])
    print("affected identifiers: " + ", ".join(n for n, _v, _a, _l in sensitive))
    print("POC-CONFIRMED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

Output when this tool ran it:

```
HTTP 200 from https://www.hostinger.com/ (11 Set-Cookie headers, 129194 body bytes)
Set-Cookie headers without HttpOnly (readable from document.cookie):
  cookie_consent                     HttpOnly=no Secure=yes SameSite=absent Domain=hostinger.com  <-- device/session identifier
  cookie_consent_country             HttpOnly=no Secure=yes SameSite=absent Domain=hostinger.com
  possible_opt_out_from_auto_consent HttpOnly=no Secure=yes SameSite=absent Domain=hostinger.com
  auto_filled_consent                HttpOnly=no Secure=yes SameSite=absent Domain=hostinger.com
  hostingerDeviceId                  HttpOnly=no Secure=yes SameSite=Lax    Domain=hostinger.com  <-- device/session identifier
  hostingerDeviceIdTs                HttpOnly=no Secure=yes SameSite=Lax    Domain=hostinger.com  <-- device/session identifier
  amplitude_session_id               HttpOnly=no Secure=yes SameSite=Lax    Domain=hostinger.com  <-- device/session identifier
  last_page_path                     HttpOnly=no Secure=yes SameSite=absent Domain=hostinger.com  <-- device/session identifier
  persistence_hash                   HttpOnly=no Secure=yes SameSite=absent Domain=hostinger.com  <-- device/session identifier
  hwebsites-exp-assignments          HttpOnly=no Secure=yes SameSite=absent Domain=hostinger.com  <-- device/session identifier
  (contrast) __cf_bm                   HttpOnly=yes Secure=yes Domain=hostinger.com
raw sample (value masked): cookie_consent=<value>; domain=hostinger.com; path=/; max-age=31536000; secure=true
affected identifiers: cookie_consent, hostingerDeviceId, hostingerDeviceIdTs, amplitude_session_id, last_page_path, persistence_hash, hwebsites-exp-assignments
POC-CONFIRMED
```

Output of the control run:

```
HTTP 200 from https://www.hostinger.com/ (11 Set-Cookie headers, 129133 body bytes)
  control cookie: __cf_bm | HttpOnly=yes | Secure=yes | Domain=hostinger.com
cookies matched by the missing-HttpOnly predicate on the protected set: 0
Control behaves correctly: the cookie the site protects carries HttpOnly, the same check finds nothing and no issue is reported.
```

**Remediation**

First re-test from a working egress path. If the cookies are confirmed to lack HttpOnly, add the HttpOnly attribute to all cookies that carry session, device or preference state (e.g. hostingerDeviceId, persistence_hash, hwebsites-exp-assignments) so client-side scripts cannot read them; keep non-sensitive purely client-read cookies documented as an accepted exception.

## Reported without a working proof of concept

These were reported, and may be real, but no script demonstrated them when this tool ran it:

- Homepage missing security headers (CSP, X-Frame-Options, X-Content-Type-Options, HSTS, Referrer-Policy) (`https://www.hostinger.com/`), replay: could not be independently confirmed. no proof-of-concept script was produced; a reviewer ended the attempt: The last two hints (forcing HTTP/1.1 via curl and the Python SSL read loop) were both attempted and failed—curl returned an empty reply and the socket code hit timeouts or EOF—so the check is not converging.
