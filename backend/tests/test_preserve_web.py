import importlib.util
from pathlib import Path
from types import SimpleNamespace
import json
import subprocess

import pytest

spec = importlib.util.spec_from_file_location("preserve_web", Path(__file__).resolve().parents[2] / "deploy" / "preserve_web.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def resource(enabled="true", hosts="example.com", job=False):
    env = [{"name": m.KEYS[0], "value": enabled}, {"name": m.KEYS[1], "value": hosts},
           {"name": "UNRELATED_SECRET", "valueFrom": {"secretKeyRef": {"name": "ignored"}}}]
    inner = {"containers": [{"env": env}]}
    if job:
        inner = {"template": {"spec": inner}}
    return {"spec": {"template": {"spec": inner}}}


def test_preserve_only_matching_enabled():
    a = m.read_config(resource())
    b = m.read_config(resource(job=True), job=True)
    assert m.approved(a, b) == (True, {"example.com"})
    for other in [("false", "example.com"), ("true", "other.example.com"), ("true", "example.com,other.example.com")]:
        assert m.approved(a, m.read_config(resource(*other)))[0] is False
    assert m.approved((False, {"example.com"}), b)[0] is False
    with pytest.raises(ValueError):
        m.read_config(resource(hosts="*.example.com"))


def test_render_only_known_vars():
    result = m.render_settings("          env:\n            - {name: KEEP, value: original}\n", True, {"example.com"})
    assert 'value: "true"' in result
    assert 'value: "example.com"' in result
    assert "KEEP" in result and "UNRELATED_SECRET" not in result


@pytest.mark.parametrize("failure", [False, True])
def test_prepare(tmp_path, failure):
    path = tmp_path / "service.yaml"
    path.write_text("          env:\n", encoding="utf-8")
    commands = []
    def fake(args, **kwargs):
        commands.append(args)
        if "update" in args:
            if failure:
                raise subprocess.CalledProcessError(1, args)
            return SimpleNamespace(stdout="")
        return SimpleNamespace(stdout=json.dumps(resource(job="jobs" in args)))
    m.prepare("example-project", "asia-northeast1", "a"*40, path, command=fake)
    text = path.read_text()
    assert ('value: "false"' if failure else 'value: "true"') in text
    assert any("update" in c and "--image" in c and "--update-env-vars" not in c for c in commands)


def test_permission_diagnostic_is_stage_specific_and_does_not_echo_stderr(tmp_path, capsys):
    path = tmp_path / "service.yaml"
    path.write_text("          env:\n", encoding="utf-8")
    def fake(args, **kwargs):
        if "update" in args:
            raise subprocess.CalledProcessError(1,args,stderr="PERMISSION_DENIED PRIVATE_SENTINEL")
        return SimpleNamespace(stdout=json.dumps(resource(job="jobs" in args)))
    m.prepare("example-project", "asia-northeast1", "a"*40, path, command=fake)
    log = capsys.readouterr().out
    assert "stage=update-web-job-image; reason=permission-denied" in log
    assert "PRIVATE_SENTINEL" not in log
    assert 'value: "false"' in path.read_text()
