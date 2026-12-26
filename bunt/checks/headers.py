"""Security header rules. `headers` is a list of (name, value) pairs."""
from . import csp, finding

WEIGHTS = {
    "Strict-Transport-Security": 25, "Content-Security-Policy": 30,
    "X-Content-Type-Options": 15, "X-Frame-Options": 15,
    "Referrer-Policy": 10, "Permissions-Policy": 5,
}
POLICIES = {
    "no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin",
    "same-origin", "strict-origin", "strict-origin-when-cross-origin", "unsafe-url",
}


def values(headers, name):
    return [v for k, v in headers if k.lower() == name.lower()]


def hsts(headers, https):
    name, fix = "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
    found = values(headers, name)
    if not https:
        return finding(name, "MISSING", "ignored by browsers over HTTP", "Serve the site over HTTPS")
    if not found:
        return finding(name, "MISSING", fix=fix)
    for part in found[0].split(";"):  
        key, _, number = part.strip().partition("=")
        number = number.strip().strip('"')
        if key.strip().lower() == "max-age" and number.isdigit():
            if int(number) >= 15552000:
                return finding(name, "OK", found[0])
            return finding(name, "WEAK", "max-age is under 180 days", fix)
    return finding(name, "WEAK", "no valid max-age", fix)


def content_security_policy(headers):
    name, fix = "Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'"
    found = values(headers, name)
    if not found:
        report_only = values(headers, name + "-Report-Only")
        detail = "report-only policy is not enforced" if report_only else ""
        return finding(name, "MISSING", detail, fix)
    issues = csp.best_problems(found)
    return finding(name, "WEAK" if issues else "OK", "; ".join(issues), fix if issues else "")


def nosniff(headers):
    name = "X-Content-Type-Options"
    found = values(headers, name)
    if not found:
        return finding(name, "MISSING", fix="nosniff")
    ok = found[0].split(",")[0].strip().lower() == "nosniff"
    return finding(name, "OK" if ok else "WEAK", found[0], "" if ok else "nosniff")


def framing(headers):
    name = "X-Frame-Options"
    if csp.restricts_framing(values(headers, "Content-Security-Policy")):
        return finding(name, "OK", "covered by CSP frame-ancestors")
    found = values(headers, name)
    if not found:
        return finding(name, "MISSING", fix="DENY or SAMEORIGIN")
    ok = found[0].strip().upper() in ("DENY", "SAMEORIGIN")
    return finding(name, "OK" if ok else "WEAK", found[0], "" if ok else "DENY")


def referrer(headers):
    name, fix = "Referrer-Policy", "strict-origin-when-cross-origin"
    found = values(headers, name)
    if not found:
        return finding(name, "MISSING", "browser default applies", fix)
    tokens = [t.strip().lower() for v in found for t in v.split(",")]
    known = [t for t in tokens if t in POLICIES]  # the last recognised token wins
    if not known or known[-1] in ("unsafe-url", "no-referrer-when-downgrade"):
        return finding(name, "WEAK", ", ".join(found), fix)
    return finding(name, "OK", known[-1])


def permissions(headers):
    name = "Permissions-Policy"
    found = ", ".join(values(headers, name)).strip()
    if not found:
        return finding(name, "MISSING", fix="camera=(), microphone=(), geolocation=()")
    if "=*" in found.replace(" ", ""):
        return finding(name, "WEAK", "a feature is allowed for every origin", "Use () or (self)")
    return finding(name, "OK", found)


def analyze(headers, https=True):
    results = [hsts(headers, https), content_security_policy(headers), nosniff(headers),
               framing(headers), referrer(headers), permissions(headers)]
    share = {"OK": 1, "WEAK": 0.5, "MISSING": 0}
    score = int(sum(WEIGHTS[r["name"]] * share[r["status"]] for r in results))
    return score, results
