import runpy
from pathlib import Path
smoke = runpy.run_path(str(Path(__file__).resolve().parents[1]/"scripts"/"production_smoke.py"))
def test_production_status_contract():
    assert smoke["run"](fetch=lambda p:410 if p in smoke["RETIRED_PATHS"] else 200,log=lambda _:None)==0
    assert smoke["run"](fetch=lambda p:200,log=lambda _:None)==len(smoke["RETIRED_PATHS"])
