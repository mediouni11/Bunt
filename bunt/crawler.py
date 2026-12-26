import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urldefrag, urljoin, urlsplit

from bs4 import BeautifulSoup

from .http_client import fetch

SKIP = ("logout", "log-out", "signout", "sign-out", "delete", "remove", "unsubscribe")


def links(base, html, host):
    for tag in BeautifulSoup(html, "html.parser").find_all("a", href=True):
        href = tag["href"]
        try:
            url = urldefrag(urljoin(base, href))[0]
            parts = urlsplit(url)
        except ValueError:
            continue
        if (parts.scheme in ("http", "https") and parts.netloc == host
                and not any(word in url.lower() for word in SKIP)):
            yield url


def crawl(start, delay=0.5, workers=1, max_pages=20):
    """Yield (final_url, headers) for HTML pages on the same host."""
    def visit(url):
        time.sleep(delay)
        try:
            return fetch(url)
        except (OSError, ValueError) as error:
            return error

    first = fetch(start)  
    host = urlsplit(first[0]).netloc
    queue, seen, done = [], {start, first[0]}, set()
    batch, count = [first], 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        while batch:
            for result in batch:
                if isinstance(result, Exception):
                    continue
                url, headers, html = result
                if urlsplit(url).netloc != host or url in done or count >= max_pages:
                    continue
                if html is None and count:
                    continue
                done.add(url)
                count += 1
                yield url, headers
                for link in links(url, html or "", host):
                    if link not in seen:
                        seen.add(link)
                        queue.append(link)
            size = min(workers, max_pages - count)
            batch, queue = list(pool.map(visit, queue[:size])), queue[size:]