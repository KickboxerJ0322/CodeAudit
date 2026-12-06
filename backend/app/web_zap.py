"""Offline ZAP passive analysis of a single captured response.

No spider/requestor/active scan. A seccomp filter inherited by Java and all
descendants denies outbound socket operations. Missing sandbox fails closed.
Raw HAR and ZAP output live only in a private temporary directory.
"""
import ctypes
import errno
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
from app.zap_guidance import describe, REF_BY_NAME

SNAPSHOT = "https://codeaudit-snapshot.invalid/"
ZAP = "/opt/zap/zap.sh"
MAX_OUTPUT = 2 * 1024 * 1024
HEADERS = {"content-type", "strict-transport-security", "content-security-policy",
           "x-content-type-options", "x-frame-options", "referrer-policy",
           "permissions-policy", "cache-control", "set-cookie"}


def lock_network():
    # Linux seccomp, not a proxy setting. No fallback on unsupported runtimes.
    os.setsid()
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(38, 1, 0, 0, 0) != 0:
        raise OSError("sandbox unavailable")
    lib = ctypes.CDLL("libseccomp.so.2")
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
    lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    ctx = lib.seccomp_init(0x7fff0000)  # allow all except the rules below
    if not ctx:
        raise OSError("sandbox unavailable")
    try:
        for name in (b"connect", b"sendto", b"sendmsg", b"sendmmsg",
                     b"io_uring_setup"):
            call = lib.seccomp_syscall_resolve_name(name)
            if call < 0 or lib.seccomp_rule_add(ctx, 0x50000 | errno.EPERM, call, 0):
                raise OSError("sandbox unavailable")
        if lib.seccomp_load(ctx):
            raise OSError("sandbox unavailable")
    finally:
        lib.seccomp_release(ctx)


def snapshot(response):
    status, headers = response[:2]
    html = response[4] if len(response) > 4 else {}
    body = html.get("_zap_body", "")
    clean = []
    for name, value in headers:
        name = name.lower()
        if name not in HEADERS or len(value) > 8192 or any(c in value for c in "\r\n"):
            continue
        if name == "set-cookie":
            # Retain attribute semantics, never session values or cookie names.
            value = "redacted=redacted" + (";" + value.split(";", 1)[1] if ";" in value else "")
        clean.append({"name":name, "value":value})
    return {"log":{"version":"1.2","creator":{"name":"CodeAudit","version":"2.0"},
        "entries":[{"startedDateTime":"2026-01-01T00:00:00Z","time":0,
        "request":{"method":"GET","url":SNAPSHOT,"httpVersion":"HTTP/1.1",
                   "cookies":[],"headers":[],"queryString":[],"headersSize":-1,"bodySize":0},
        "response":{"status":status,"statusText":"","httpVersion":"HTTP/1.1",
                    "cookies":[],"headers":clean,
                    "content":{"size":len(body.encode()),"mimeType":"text/html","text":body},
                    "redirectURL":"","headersSize":-1,"bodySize":len(body.encode())},
        "cache":{},"timings":{"send":0,"wait":0,"receive":0}}]}}


def project(raw):
    alerts = {}
    for site in raw.get("site", []):
        for item in site.get("alerts", []):
            plugin = str(item.get("pluginid", ""))
            if not re.fullmatch(r"[0-9]{1,8}", plugin):
                continue
            ref = str(item.get("alertRef", item.get("alertref", plugin)))
            if not re.fullmatch(re.escape(plugin)+r"(?:-[0-9]{1,4})?", ref):
                ref = plugin
            risk, confidence = str(item.get("riskcode", "")), str(item.get("confidence", ""))
            if risk not in {"0","1","2","3"} or confidence not in {"0","1","2","3","4"}:
                continue
            name = item.get("name",item.get("alert",""))
            name = name if isinstance(name,str) else ""
            inferred = ref == plugin and name in REF_BY_NAME and REF_BY_NAME[name].split("-")[0] == plugin
            if inferred:
                ref = REF_BY_NAME[name]
            cwe = str(item.get("cweid",""))
            row = {"plugin_id":plugin,"alert_ref":ref,"alert_ref_source":"fixed_name_mapping" if inferred else "zap_report","risk":int(risk),"confidence":int(confidence),
                "count":min(1000,len(item.get("instances",[]))),
                "reference":"https://www.zaproxy.org/docs/alerts/"+ref+"/",
                "cwe": "CWE-"+cwe if re.fullmatch(r"[1-9][0-9]{0,5}",cwe) else None}
            row.update(describe(ref,plugin,name,int(risk),int(confidence)))
            if ref in alerts:
                row["count"] = min(1000, row["count"]+alerts[ref]["count"])
                row["risk"] = max(row["risk"], alerts[ref]["risk"])
                row["risk_label"] = {0:"情報",1:"低",2:"中",3:"高"}[row["risk"]]
            alerts[ref] = row
    return list(alerts.values())[:100]


def execute(response):
    if not Path(ZAP).is_file():
        raise RuntimeError("ZAP unavailable")
    with tempfile.TemporaryDirectory(prefix="codeaudit-zap-") as directory:
        root = Path(directory)
        (root/"snapshot.har").write_text(json.dumps(snapshot(response)), encoding="utf-8")
        # Fixed plan. Untrusted content can never add automation jobs or URLs.
        plan = {"env":{"contexts":[{"name":"snapshot","urls":[SNAPSHOT]}],
            "parameters":{"failOnError":True,"failOnWarning":False,"continueOnFailure":False}},
            "jobs":[
                {"type":"import","parameters":{"type":"har","fileName":str(root/"snapshot.har"),
                    "sendRequests":False,"maxMessages":1}},
                {"type":"passiveScan-wait","parameters":{"maxDuration":1}},
                {"type":"report","parameters":{"template":"traditional-json","reportDir":directory,
                    "reportFile":"result","displayReport":False}}]}
        # JSON is a strict subset of YAML; Automation Framework accepts it.
        (root/"plan.yaml").write_text(json.dumps(plan), encoding="utf-8")
        env = {"PATH":"/usr/bin:/bin","HOME":directory,"LANG":"C.UTF-8",
               "JAVA_TOOL_OPTIONS":"-Xmx768m"}
        proc = subprocess.Popen([ZAP,"-cmd","-dir",str(root/"home"),"-autorun",str(root/"plan.yaml"),
            "-config","autoupdate.checkOnStart=false","-config","autoupdate.downloadNewRelease=false"],
            cwd=directory,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
            preexec_fn=lock_network)
        try:
            code = proc.wait(timeout=65)
            path = root/"result.json"
            if code or not path.is_file() or path.stat().st_size > MAX_OUTPUT:
                raise RuntimeError("ZAP incomplete")
            raw = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(raw,dict) or not isinstance(raw.get("site"),list) or len(raw["site"]) != 1:
                raise ValueError("ZAP report invalid")
            return project(raw)
        finally:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()


def passive(report, response, executor=execute):
    check = next(c for c in report["checks"] if c["rule_id"]=="zap")
    if report["http_status"] != 200 or report.get("html_state") != "pass":
        report["zap_review"] = {"state":"not_applicable","alerts":[]}
        check.update(state="not_applicable",evidence="HTTP 200の解析可能HTML以外はZAP対象外")
        return
    try:
        alerts = executor(response)
        report["zap_review"] = {"state":"completed","alerts":alerts,
            "scope":"取得済みトップページ応答のZAPパッシブ解析。追加通信・巡回・攻撃なし"}
        check.update(state="review" if alerts else "pass",
            evidence=f"ZAPパッシブ解析完了：{len(alerts)}種類の確認候補。サイト全体の安全性を保証しません")
    except Exception:
        report["zap_review"] = {"state":"error","alerts":[]}
        check.update(state="error",evidence="ZAP実行・ネットワーク遮断・結果検証のいずれかが未完了")
