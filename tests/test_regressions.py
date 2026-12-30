"""One test per fault that the unit tests missed because they fed tidy events to each part."""
import json
import os
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from src.evaluator import Evaluator, Scenario, ScenarioResult
from src.evidence import EvidenceCollector, IntegrityVerifier
from src.logger import log_event

REPO = Path(__file__).resolve().parent.parent


def make_incident(incident_id="inc-1"):
    return {
        "incident_id": incident_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "state": "CONFIRMED",
        "rule_id": "R003",
        "measured_value": 30,
        "threshold_value": 30,
        "severity": "CONFIRMED",
        "details": "Mass file impact",
    }


@pytest.fixture
def package(tmp_path):
    """Evidence package built from events in the exact shape the monitor logs them."""
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    edited = sandbox / "edited.txt"
    renamed_from = sandbox / "report.txt"
    renamed_to = sandbox / "report.encrypted"
    edited.write_text("edited")
    renamed_to.write_text("renamed")

    log = tmp_path / "events.jsonl"
    # The monitor writes dest_path: null for everything that is not a rename.
    log_event(str(log), {"event_type": "modified", "src_path": str(edited), "dest_path": None})
    log_event(str(log), {"event_type": "moved", "src_path": str(renamed_from),
                         "dest_path": str(renamed_to)})
    # Older than the 60 second window: must stay out of the package.
    with open(log, "a", encoding="utf-8") as f:
        f.write(json.dumps({"event_type": "modified", "src_path": str(sandbox / "old.txt"),
                            "dest_path": None, "timestamp": "2020-01-01T00:00:00+00:00"}) + "\n")

    collector = EvidenceCollector(str(sandbox), str(log), str(tmp_path / "evidence"),
                                  str(tmp_path / "baseline"))
    collector.collect(make_incident())
    return tmp_path / "evidence" / "inc-1"


def test_collector_accepts_events_without_dest_path(package):
    for name in ("summary.json", "timeline.jsonl", "hashes.json", "manifest.json", "report.md"):
        assert (package / name).exists(), name
    assert (package / "artifacts" / "edited.txt").read_text() == "edited"
    assert (package / "artifacts" / "report.encrypted").read_text() == "renamed"
    assert set(IntegrityVerifier.verify(str(package)).values()) == {"PASS"}


def test_timeline_holds_the_events_in_the_window(package):
    events = [json.loads(line) for line in (package / "timeline.jsonl").read_text().splitlines()]
    assert [e["event_type"] for e in events] == ["modified", "moved"]


def make_evaluator(tmp_path, **kwargs):
    return Evaluator(sandbox_root=str(tmp_path / "sandbox"), evidence_root=str(tmp_path / "evidence"),
                     logs_root=str(tmp_path / "logs"), **kwargs)


def test_evaluator_setup_does_not_trip_the_detector(tmp_path):
    result = make_evaluator(tmp_path, settle_seconds=1.0).run_scenario(
        Scenario("quiet", "sub_threshold", None, ""))
    assert result.error is None
    assert not result.detected


def test_evaluator_measures_a_real_attack(tmp_path):
    evaluator = make_evaluator(tmp_path, settle_seconds=1.0)
    result = evaluator.run_scenario(Scenario("attack", "confirmed", "CONFIRMED", ""))
    assert result.detected
    assert result.state == "CONFIRMED"
    assert result.latency > 0  # negative meant the alert fired before the attack began
    assert result.integrity
    # Nothing from this scenario may leak into the next one.
    time.sleep(0.5)
    evaluator.clear_logs()
    time.sleep(0.5)
    assert evaluator.events_log.read_text() == ""


def test_report_folder_is_created(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    metrics = {"precision": 1.0, "recall": 1.0, "f1": 1.0, "avg_latency": 0.5}
    make_evaluator(tmp_path)._generate_summary(metrics, [ScenarioResult("S1", True)])
    assert (tmp_path / "reports" / "evaluation_summary.md").exists()


@pytest.mark.parametrize("command", [["src/monitor.py"], ["-m", "src.monitor"]])
def test_monitor_keeps_running_until_interrupted(tmp_path, command):
    if command[0] != "-m":
        command = [str(REPO / command[0])]
    env = {**os.environ, "PYTHONPATH": str(REPO) if command[0] == "-m" else ""}
    proc = subprocess.Popen([sys.executable, *command], cwd=tmp_path, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        log = tmp_path / "logs" / "events.jsonl"
        deadline = time.time() + 10
        n = 0
        # Keep writing until the watcher is up and has logged something.
        while time.time() < deadline and proc.poll() is None and not log.exists():
            if (tmp_path / "data" / "sandbox").exists():
                (tmp_path / "data" / "sandbox" / f"note_{n % 3}.txt").write_text("hello")
                n += 1
            time.sleep(0.2)
        assert proc.poll() is None, proc.communicate()[0]
        assert log.exists()
        proc.send_signal(signal.SIGINT)
        out, _ = proc.communicate(timeout=10)
        assert proc.returncode == 0, out
        assert "Traceback" not in out
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


@pytest.mark.parametrize("script", ["dashboard", "evaluator"])
def test_other_scripts_import_when_run_by_path(tmp_path, script):
    """Same import fault as the monitor. run_path with another name skips the main block."""
    code = f"import runpy, sys; sys.path[0] = {str(REPO / 'src')!r}; runpy.run_path({str(REPO / 'src' / (script + '.py'))!r}, run_name='check')"
    done = subprocess.run([sys.executable, "-c", code], cwd=tmp_path, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


def test_simulator_setup_works_on_its_own(tmp_path):
    done = subprocess.run([sys.executable, str(REPO / "src" / "simulator.py"), "--setup"],
                          cwd=tmp_path, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    assert len(list((tmp_path / "data/sandbox/sim_test").iterdir())) == 100


def test_report_shows_false_alarms_as_false_alarms(tmp_path, monkeypatch):
    """The Expected column used to repeat the detection result instead of the expectation."""
    monkeypatch.chdir(tmp_path)
    metrics = {"precision": 0.0, "recall": 0.0, "f1": 0.0, "avg_latency": 0.0}
    make_evaluator(tmp_path)._generate_summary(
        metrics, [ScenarioResult("quiet", True, "CONFIRMED", 0.5, True)],
        [Scenario("quiet", "normal", None, "")])
    report = (tmp_path / "reports" / "evaluation_summary.md").read_text()
    assert "| quiet | None | True | CONFIRMED |" in report
