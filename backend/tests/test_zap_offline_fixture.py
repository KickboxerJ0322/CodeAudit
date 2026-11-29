from pathlib import Path
import runpy

ROOT = Path(__file__).resolve().parents[2]


def test_synthetic_har_has_only_two_fixed_get_responses():
    fixture = runpy.run_path(str(ROOT / "backend/scripts/zap_offline_fixture.py"))
    entries = fixture["build_fixture"]()["log"]["entries"]
    assert len(entries) == 2
    for row, path in zip(entries, ("/before", "/after")):
        assert row["request"]["url"] == "https://codeaudit-fixture.invalid" + path
        assert row["request"]["method"] == "GET"
        assert row["request"]["cookies"] == row["response"]["cookies"] == []
        assert row["response"]["status"] == 200
        assert row["response"]["redirectURL"] == ""
    before, after = ({h["name"]:h["value"] for h in row["response"]["headers"]} for row in entries)
    assert "Content-Security-Policy" not in before
    assert "X-Content-Type-Options" not in before
    assert after["X-Content-Type-Options"] == "nosniff"
    assert "frame-ancestors 'none'" in after["Content-Security-Policy"]
    plan = (ROOT / "tests/zap-offline/plan.yaml").read_text()
    assert "sendRequests: false" in plan and "maxMessages: 2" in plan
    assert [line.strip() for line in plan.splitlines() if line.startswith("  - type: ")] == [
        "- type: import", "- type: passiveScan-wait", "- type: report"]
