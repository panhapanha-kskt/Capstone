import threading

import pytest

from dashboard import server


@pytest.fixture
def ready_state(monkeypatch, tmp_path):
    state = server.STATE
    for name, value in {
        "mode": "live",
        "mode_generation": 0,
        "watch_dir": str(tmp_path),
        "status": "idle",
        "step": "",
        "error": "",
        "runs": 3,
        "last_run_at": 1.0,
        "last_duration": 0.5,
        "history": [{"total": 3}],
        "first_seen": {"live-alert": 1.0},
        "baseline_loaded": True,
        "alerts_mtime": 1.0,
        "alerts_data": {"alerts": [{"id": "live-alert"}]},
    }.items():
        monkeypatch.setattr(state, name, value)
    monkeypatch.setattr(server, "MODE_CHANGED", threading.Event())
    return state


def test_switching_modes_resets_feed_and_selects_isolated_store(ready_state):
    assert server.switch_mode("demo") is True

    assert ready_state.mode == "demo"
    assert ready_state.mode_generation == 1
    assert ready_state.alerts_data is None
    assert ready_state.history == []
    assert ready_state.first_seen == {}
    assert ready_state.runs == 0
    assert server.MODE_CHANGED.is_set()
    assert server.current_store() is server.DEMO_STORE
    assert server.DEMO_STORE.files["alerts"] != server.STORE.files["alerts"]


def test_switching_back_to_live_loads_live_alerts(monkeypatch, ready_state):
    ready_state.mode = "demo"
    loaded = []
    monkeypatch.setattr(server, "load_alerts", lambda force=False: loaded.append(force))

    assert server.switch_mode("live") is True

    assert ready_state.mode == "live"
    assert loaded == [True]
    assert server.current_store() is server.STORE


def test_mode_switch_rejected_during_pipeline_run(ready_state):
    ready_state.status = "running"

    with pytest.raises(server.ModeSwitchError) as error:
        server.switch_mode("demo")

    assert error.value.status_code == 409
    assert ready_state.mode == "live"


def test_demo_state_does_not_expose_live_monitoring_or_sources(monkeypatch, ready_state):
    ready_state.mode = "demo"
    ready_state.alerts_data = {
        "alerts": [{
            "alert_id": "demo-alert",
            "timestamp": "2026-11-27T00:00:00",
            "rule_name": "Demo detection",
            "severity": "Medium",
            "client_ip": "192.0.2.10",
            "domain": "demo.example",
            "details": {},
        }],
        "total_alerts": 1,
        "total_queries_analyzed": 100,
    }
    monkeypatch.setattr(
        server,
        "read_json",
        lambda path: {"retrain_recommended": True} if path == server.MONITOR else {},
    )

    state = server.build_state()

    assert state["monitoring"] is None
    assert state["models"] == {
        "last_trained": None,
        "total_samples": None,
        "attack_samples": None,
        "benign_samples": None,
    }
    assert state["sources"] == []
    assert state["health"]["band"] == "Healthy"
    assert state["health"]["alerts_file_mtime"] is None
