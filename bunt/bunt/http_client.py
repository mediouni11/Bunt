import urllib.error
import urllib.request
from . import __version__
from .checks.cors import TEST_ORIGIN

def fetch(url):
    """Return (final_url, header_pairs, html_or_None)."""
    request = urllib.request.Request(
        url, headers={"User-Agent": f"bunt/{__version__}", "Origin": TEST_ORIGIN})
    try:
        response = urllib.request.urlopen(request, timeout=10)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        html = None
        if "text/html" in response.headers.get("Content-Type", ""):
            html = response.read(500_000).decode("utf-8", "replace")
        return response.geturl(), list(response.headers.items()), html
