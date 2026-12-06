"""Read-only production checks; retired history/LOD resources are not served."""
import sys
from urllib.request import Request, build_opener, ProxyHandler, HTTPRedirectHandler
from urllib.error import HTTPError, URLError
ORIGIN = "https://codeaudit-331230486346.asia-northeast1.run.app"
PUBLIC_PATHS = ("/", "/api/health", "/api/limits", "/api/public/config", "/api/web/config")
RETIRED_PATHS = ("/lod", "/lod/v1/dataset.jsonld", "/lod/risk", "/lod/sparql", "/vocab", "/id/dataset/header-education-v1")
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None
def request(path):
    if path not in PUBLIC_PATHS + RETIRED_PATHS:
        raise ValueError("outside scope")
    try:
        response = build_opener(ProxyHandler({}), NoRedirect()).open(
            Request(ORIGIN+path, method="GET"),timeout=10)
    except HTTPError as e:
        response = e
    with response:
        return response.code
def run(fetch=request, log=print):
    failed = 0
    for path in PUBLIC_PATHS + RETIRED_PATHS:
        try:
            ok = fetch(path) == (410 if path in RETIRED_PATHS else 200)
        except (OSError, URLError, ValueError):
            ok = False
        failed += not ok
        log(("PASS " if ok else "FAIL ") + path)
    return failed
if __name__ == "__main__":
    sys.exit(bool(run()))
