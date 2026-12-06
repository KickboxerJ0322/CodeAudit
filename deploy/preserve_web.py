"""Preserve only existing, mutually approved WebAudit config. No secrets logged.

An absent/inaccessible/mismatched Job or failed image update disables WebAudit
in the rendered API manifest; code audit can still deploy. Never create a Job
or alter its allowlist/enable flag here. Do not run concurrent admin changes.
"""
import argparse
import json
import re
import subprocess
from pathlib import Path

HOST = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?")
KEYS = ("CODEAUDIT_WEB_AUDIT_ENABLED", "CODEAUDIT_WEB_AUDIT_ALLOWED_HOSTS")


def read_config(resource, job=False):
    spec = resource["spec"]["template"]["spec"]
    if job:
        spec = spec["template"]["spec"]
    containers = spec["containers"]
    if len(containers) != 1:
        raise ValueError("expected single container")
    selected = {}
    for entry in containers[0].get("env", []):
        name = entry.get("name")
        if name in KEYS:
            if name in selected or "valueFrom" in entry or not isinstance(entry.get("value"), str):
                raise ValueError("invalid WebAudit setting")
            selected[name] = entry["value"]
    enabled = selected.get(KEYS[0], "false").lower()
    if enabled not in {"true", "false"}:
        raise ValueError("invalid enable flag")
    hosts = {h.strip().lower() for h in selected.get(KEYS[1], "").split(",") if h.strip()}
    if any(not HOST.fullmatch(h) for h in hosts):
        raise ValueError("invalid allowlist")
    return enabled == "true", hosts


def approved(service, job):
    api_enabled, api_hosts = service
    job_enabled, job_hosts = job
    # Never infer new approval from just one side or a mismatched configuration.
    return bool(api_enabled and job_enabled and api_hosts and api_hosts == job_hosts), api_hosts


def render_settings(text, enabled, hosts):
    if any(not HOST.fullmatch(h) for h in hosts):
        raise ValueError("invalid allowlist")
    if enabled and not hosts:
        raise ValueError("empty enabled allowlist")
    if any(key in text for key in KEYS):
        raise ValueError("WebAudit settings already in template")
    marker = "          env:\n"
    if text.count(marker) != 1:
        raise ValueError("unexpected service template")
    values = {KEYS[0]: str(enabled).lower(), KEYS[1]: ",".join(sorted(hosts))}
    return text.replace(marker, marker + "".join(
        f"            - {{name: {key}, value: {json.dumps(value)}}}\n"
        for key, value in values.items()))


def prepare(project, region, sha, service_yaml, command=subprocess.run):
    flags = ["--project", project, "--region", region, "--quiet"]

    def call(args):
        return command(["gcloud", "run", *args, *flags], capture_output=True,
                       text=True, check=True, timeout=300)

    def describe(kind, name):
        return json.loads(call([kind, "describe", name, "--format=json"]).stdout)

    enabled, hosts = False, set()
    stage = "describe-service"
    try:
        first_service = read_config(describe("services", "codeaudit"))
        hosts = first_service[1]
        stage = "describe-web-job"
        first_job = read_config(describe("jobs", "codeaudit-web-worker"), job=True)
        image = f"{region}-docker.pkg.dev/{project}/codeaudit/web-worker:{sha}"
        stage = "update-web-job-image"
        call(["jobs", "update", "codeaudit-web-worker", "--image", image, "--memory", "2Gi", "--task-timeout", "180s"])
        stage = "recheck-service"
        latest_service = read_config(describe("services", "codeaudit"))
        stage = "recheck-web-job"
        latest_job = read_config(describe("jobs", "codeaudit-web-worker"), job=True)
        hosts = latest_service[1]
        enabled, _ = approved(latest_service, latest_job)
        # Configuration changed while preparing: fail closed.
        if first_service != latest_service or first_job != latest_job:
            enabled = False
        print("WebAudit job image updated; API intake " + ("preserved" if enabled else "disabled"))
    except (subprocess.SubprocessError, OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        # Classify stderr without emitting it, command arguments or resource config.
        detail = str(getattr(exc, "stderr", "") or "").lower()
        if isinstance(exc, subprocess.TimeoutExpired):
            reason = "timeout"
        elif "permission_denied" in detail or "permission denied" in detail or "does not have permission" in detail or "iam.serviceaccounts.actas" in detail:
            reason = "permission-denied"
        elif "not_found" in detail or "not found" in detail or "does not exist" in detail:
            reason = "resource-not-found"
        elif isinstance(exc, subprocess.CalledProcessError):
            reason = "gcloud-command-failed"
        elif isinstance(exc, (ValueError, KeyError, TypeError, AttributeError)):
            reason = "invalid-resource-config"
        else:
            reason = "local-command-error"
        print(f"::warning::WebAudit API intake disabled; stage={stage}; reason={reason}. Check scoped deployer permissions and job existence.")
    path = Path(service_yaml)
    path.write_text(render_settings(path.read_text(encoding="utf-8"), enabled, hosts), encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--project", required=True)
    parser.add_argument("--region", required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--service-yaml", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", args.project) or not re.fullmatch(r"[a-z]+-[a-z]+[0-9]", args.region) or not re.fullmatch(r"[a-f0-9]{40}", args.sha):
        parser.error("project/region/sha invalid")
    prepare(args.project, args.region, args.sha, args.service_yaml)
