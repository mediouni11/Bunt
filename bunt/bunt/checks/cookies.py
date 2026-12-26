from .headers import values

def check(headers, https):
    issues = []
    for cookie in values(headers, "Set-Cookie"):
        first, *attributes = cookie.split(";")
        name = first.split("=", 1)[0].strip()
        attrs = {a.partition("=")[0].strip().lower(): a.partition("=")[2].strip().lower()
                 for a in attributes}
        missing = [f for f in ("HttpOnly", "SameSite") if f.lower() not in attrs]
        if https and "secure" not in attrs:
            missing.insert(0, "Secure")
        if missing:
            issues.append(f"Cookie '{name}' lacks: {', '.join(missing)}")
        if attrs.get("samesite") == "none" and "secure" not in attrs:
            issues.append(f"Cookie '{name}' uses SameSite=None without Secure")
    return issues
