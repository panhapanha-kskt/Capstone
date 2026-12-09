"""Live SOC gateway wiring: private backend, supervised login, internal verdict export."""

import importlib.util
import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from dns_detect.soc import config  # noqa: E402


def _module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_live_soc_gateway_wiring(tmp_path):
    cfg = config.load(ROOT / "config" / "soc.yaml")
    token = tmp_path / "token"
    token.write_text("x" * 32)
    credentials = tmp_path / "credentials.json"
    credentials.write_text("[]")
    cfg["detector"]["gateway"].update(internal_token_file=str(token),
                                        credentials_file=str(credentials), binary=sys.executable)
    config.validate_gateway(cfg)
    children = {name: (argv, health) for name, argv, health, _ in config.children(cfg, "detector")}
    assert set(children) == {"listener", "dashboard", "gateway"}
    assert children["dashboard"][0][2:4] == ["--port", "9002"]
    assert children["dashboard"][0][-2:] == ["--watch", "infra/technitium-elk/data/dns_logs"]
    assert children["dashboard"][1] == "http://127.0.0.1:9002/api/health"
    assert children["gateway"][1] == "http://127.0.0.1:9000/healthz"
    assert cfg["triggers"]["verdicts"]["export_url"] == "http://127.0.0.1:9002"
    assert cfg["detector"]["standalone_capture"] is True


def test_verdict_export_sends_internal_token(monkeypatch):
    export = _module("export_feedback_labels_live_test", ROOT / "scripts" / "export_feedback_labels.py")
    seen = {}

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def read(self):
            return json.dumps({"records": [{"verdict": "true_positive"}]}).encode()

    def urlopen(request, timeout):
        seen["token"] = request.get_header("X-soc-internal-token")
        seen["url"] = request.full_url
        return Response()

    monkeypatch.setenv("SOC_INTERNAL_TOKEN", "test-internal-token")
    monkeypatch.setattr(export.urllib.request, "urlopen", urlopen)
    assert export.fetch("http://127.0.0.1:9002/api/feedback/export") == [
        {"verdict": "true_positive"}]
    assert seen == {"token": "test-internal-token",
                    "url": "http://127.0.0.1:9002/api/feedback/export"}
