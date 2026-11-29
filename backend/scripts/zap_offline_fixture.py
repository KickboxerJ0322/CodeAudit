"""Generate two fictional HAR records; no network or user data."""
import json
import sys
from pathlib import Path

ORIGIN = "https://codeaudit-fixture.invalid"
BODY = "<!doctype html><html lang=\"en\"><head><title>CodeAudit fictional fixture</title></head><body><p>Educational fixture only.</p></body></html>"


def headers(items):
    return [{"name": name, "value": value} for name, value in items]


def entry(path, protected):
    response_headers = [("Content-Type", "text/html; charset=utf-8"),
                        ("Content-Length", str(len(BODY.encode("utf-8")))),
                        ("Cache-Control", "no-store")]
    if protected:
        response_headers += [
            ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Strict-Transport-Security", "max-age=31536000"),
        ]
    return {
        "startedDateTime": "2026-11-29T00:00:00.000Z", "time": 1,
        "request": {
            "method": "GET", "url": ORIGIN + path, "httpVersion": "HTTP/1.1",
            "headers": headers([("Host", "codeaudit-fixture.invalid"), ("Accept", "text/html")]),
            "cookies": [], "queryString": [], "headersSize": -1, "bodySize": 0,
        },
        "response": {
            "status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1",
            "headers": headers(response_headers), "cookies": [],
            "content": {"size": len(BODY.encode("utf-8")), "mimeType": "text/html", "text": BODY},
            "redirectURL": "", "headersSize": -1, "bodySize": len(BODY.encode("utf-8")),
        },
        "cache": {}, "timings": {"send": 0, "wait": 1, "receive": 0},
    }


def build_fixture():
    return {"log": {"version": "1.2", "creator": {"name": "CodeAudit synthetic fixture", "version": "1"},
                    "entries": [entry("/before", False), entry("/after", True)]}}


if __name__ == "__main__":
    Path(sys.argv[1]).write_text(json.dumps(build_fixture()), encoding="utf-8")
