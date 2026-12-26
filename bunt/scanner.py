from urllib.parse import urlsplit
from .checks import cookies, cors, disclosure, headers as header_checks, tls
from .crawler import crawl

def normalize(target):
    if "://" not in target:
        target = "https://" + target
    parts = urlsplit(target)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError("enter a valid http(s) site")
    return target if parts.path else target + "/"


def scan(target, delay=0.5, workers=1, max_pages=20):
    pages = []
    for url, headers in crawl(normalize(target), delay, workers, max_pages):
        https = url.startswith("https://")
        score, findings = header_checks.analyze(headers, https)
        issues = (cookies.check(headers, https) + cors.check(headers)
                  + disclosure.check(headers))
        pages.append({"url": url, "score": score, "findings": findings, "issues": issues})

    parts = urlsplit(pages[0]["url"])
    if parts.scheme == "https":
        info, issues = tls.check(parts.hostname, parts.port or 443)
    else:
        info, issues = "none", ["The site does not use HTTPS"]
    return {"target": pages[0]["url"], "tls": info, "tls_issues": issues,
            "score": sum(p["score"] for p in pages) // len(pages), "pages": pages}
