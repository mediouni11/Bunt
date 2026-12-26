from .headers import values

TEST_ORIGIN = "https://bunt-test.invalid"

def check(headers):
    origin = ", ".join(values(headers, "Access-Control-Allow-Origin"))
    credentials = "true" in values(headers, "Access-Control-Allow-Credentials")
    if origin == TEST_ORIGIN:
        extra = " WITH credentials (high risk)" if credentials else ""
        return [f"CORS reflects an untrusted Origin{extra}"]
    if origin == "*":
        return ["CORS allows any origin (*): confirm this is intended"]
    return []
