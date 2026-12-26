import threading
from http.cookiejar import DefaultCookiePolicy

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from . import __version__
from .checks.cors import TEST_ORIGIN

_local = threading.local()


def _session():
    """One session per thread: reuses connections and retries temporary errors."""
    if not hasattr(_local, "session"):
        session = requests.Session()
        session.headers.update({"User-Agent": f"bunt/{__version__}", "Origin": TEST_ORIGIN})
        session.cookies.set_policy(DefaultCookiePolicy(allowed_domains=[]))  # keep no cookies
        retry = Retry(total=2, backoff_factor=1, status_forcelist=(429, 502, 503, 504),
                      raise_on_status=False)
        for scheme in ("http://", "https://"):
            session.mount(scheme, HTTPAdapter(max_retries=retry))
        _local.session = session
    return _local.session


def fetch(url):
    """Return (final_url, header_pairs, html_or_None)."""
    with _session().get(url, timeout=10, stream=True) as response:
        html = None
        if "text/html" in response.headers.get("Content-Type", ""):
            body = response.raw.read(500_000, decode_content=True)
            html = body.decode("utf-8", "replace")
        # raw headers keep repeated Set-Cookie lines separate
        return response.url, list(response.raw.headers.items()), html
