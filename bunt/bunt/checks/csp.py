"""Content-Security-Policy analysis."""

def parse(policy):
    directives = {}
    for part in policy.split(";"):
        words = part.split()
        if words: 
            directives.setdefault(words[0].lower(), [w.lower() for w in words[1:]])
    return directives

def problems(policy):
    d, found = parse(policy), []
    scripts = d.get("script-src", d.get("default-src"))
    if scripts is None:
        found.append("no script-src or default-src")
    else:
        hashed = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in scripts)
        strict = "'strict-dynamic'" in scripts
        if "'unsafe-inline'" in scripts and not (hashed or strict):
            found.append("scripts allow 'unsafe-inline'")
        if "'unsafe-eval'" in scripts:
            found.append("scripts allow 'unsafe-eval'")
        if not strict and {"*", "http:", "https:", "data:"} & set(scripts):
            found.append("script sources are too broad")
    if d.get("object-src", d.get("default-src")) != ["'none'"]:
        found.append("object-src is not 'none'")
    if "base-uri" not in d:
        found.append("base-uri is not set")
    return found

def best_problems(header_values):
    """Several policies are all enforced, so report the strictest one."""
    policies = [p for v in header_values for p in v.split(",") if p.strip()]
    return min((problems(p) for p in policies), key=len, default=["empty policy"])


def restricts_framing(header_values):
    for value in header_values:
        for policy in value.split(","):
            sources = parse(policy).get("frame-ancestors")
            if sources is not None and not {"*", "http:", "https:"} & set(sources):
                return True
    return False
