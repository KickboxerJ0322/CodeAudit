"""Container-only offline ZAP integration, uses no user data or network."""
import errno
import subprocess
import sys
from app.web_zap import execute, lock_network
from app.web_html import analyze_html

def main():
    # Kernel rejection is required even if a proxy or network is available.
    child = subprocess.run([sys.executable,"-c",
        "import socket,errno; s=socket.socket(); "
        "\ntry: s.connect(('127.0.0.1',9))"
        "\nexcept OSError as e: assert e.errno==errno.EPERM"
        "\nelse: raise AssertionError('egress not blocked')"],
        preexec_fn=lock_network,env={"PATH":"/usr/bin:/bin"},capture_output=True,timeout=10)
    assert child.returncode == 0, "network sandbox failed"
    html = analyze_html(b"<html><head><title>Fixture</title></head><body>fixture</body></html>","example.com")
    html["_zap_body"] = "<html><head><title>Fixture</title></head><body>fixture</body></html>"
    alerts = execute((200,[("Content-Type","text/html; charset=utf-8")],"TLSv1.3",None,html))
    ids = {a["plugin_id"] for a in alerts}
    assert {"10038","10021"} <= ids, "expected passive checks missing"
    print("ZAP runtime, passive rules and outbound network sandbox verified")
if __name__=="__main__":
    main()
