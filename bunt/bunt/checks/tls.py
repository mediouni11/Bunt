import socket
import ssl
import time


def check(host, port=443):
    """Return (description, issues)."""
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                expires = ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"])
                days = int((expires - time.time()) // 86400)
                version = tls.version()
    except OSError as error:
        return "unknown", [f"TLS check failed: {error}"]
    issues = [f"Certificate expires in {days} days"] if days < 15 else []
    if version in ("TLSv1", "TLSv1.1"):
        issues.append(f"Outdated protocol: {version}")
    return f"{version}, certificate expires in {days} days", issues
