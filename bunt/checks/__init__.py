def finding(name, status, detail="", fix=""):
    """status is OK, WEAK or MISSING."""
    return {"name": name, "status": status, "detail": detail, "fix": fix}
