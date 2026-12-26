ICONS = {"OK": "[+]", "WEAK": "[!]", "MISSING": "[-]"}

def render(result):
    lines = [f"Target: {result['target']}", f"TLS:    {result['tls']}", "",
             "Security headers (first page):"]
    for f in result["pages"][0]["findings"]:
        lines.append(f"  {ICONS[f['status']]} {f['name']}: {f['status']}")
        if f["status"] != "OK":
            if f["detail"]:
                lines.append(f"        why: {f['detail']}")
            if f["fix"]:
                lines.append(f"        fix: {f['fix']}")
    issues = sorted(set(result["tls_issues"]).union(*(p["issues"] for p in result["pages"])))
    if issues:
        lines += ["", "Other issues:"] + [f"  [!] {i}" for i in issues]
    lines += ["", f"Pages scanned: {len(result['pages'])}"]
    lines += [f"  {p['score']:>3}/100  {p['url']}" for p in result["pages"]]
    lines += ["", f"Average header score: {result['score']}/100"]
    return "\n".join(lines)
