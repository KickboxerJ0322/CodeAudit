from html.parser import HTMLParser
from app.public_theme import NAV, CSS, CSP, csp_hash
from app.public_lod import RESOURCES, public_response

class Page(HTMLParser):
    def __init__(self):
        super().__init__(); self.nav=[]; self.active=[]; self.links=[]; self.ids=set(); self.style=""; self.in_style=False; self.in_nav=False
    def handle_starttag(self,tag,attrs):
        a=dict(attrs)
        if "id" in a:
            assert a["id"] not in self.ids
            self.ids.add(a["id"])
        if tag=="style": self.in_style=True
        if tag=="nav" and a.get("class")=="site-nav": self.in_nav=True
        if tag=="a":
            self.links.append(a["href"])
            if self.in_nav:
                self.nav.append(a["href"])
                if a.get("aria-current")=="page": self.active.append(a["href"])
        assert not any(k.startswith("on") or k=="style" for k in a)
    def handle_endtag(self,tag):
        if tag=="style": self.in_style=False
        if tag=="nav": self.in_nav=False
    def handle_data(self,data):
        if self.in_style:self.style+=data

def test_common_navigation_theme_and_security():
    for path,_ in NAV:
        response=public_response("GET",path)
        page=Page();page.feed(response.body.decode())
        assert page.nav==[url for url,_ in NAV]
        assert page.active==[path]
        assert page.style==CSS and csp_hash(CSS) in response.headers["content-security-policy"]
        assert "connect-src 'none'" in response.headers["content-security-policy"]
        assert "'unsafe-inline'" not in response.headers["content-security-policy"]
        assert "script-src" in response.headers["content-security-policy"] if path.endswith("/explore") else "script-src" not in response.headers["content-security-policy"]
        for href in page.links:
            if href.startswith("#"):assert href[1:] in page.ids
            elif href.startswith("/"):assert href=="/" or href.split("#",1)[0] in RESOURCES
        assert public_response("POST",path) is None
    assert public_response("GET","/lod").headers["content-security-policy"]==CSP
    assert public_response("GET","/lod/risk").headers["content-security-policy"]==CSP
    assert public_response("GET","/") is None
    assert public_response("GET","/api/web/config") is None
