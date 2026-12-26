import re

from .headers import values

def check(headers):
    issues = []
    for name in ("Server", "X-Powered-By", "X-AspNet-Version"):
        for value in values(headers, name):
            if re.search(r"\d+\.\d+", value):
                issues.append(f"{name} discloses a version: {value}")
    return issues
