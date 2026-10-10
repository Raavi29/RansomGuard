import os
import pytest
import json
import time
from pathlib import Path
from src.detector import DetectionEngine, Rule
from src.simulator import SafeSimulator

@pytest.fixture
def detector_env(tmp_path):
    sandbox = tmp_path / "sandbox"
    logs = tmp_path / "logs"
    sandbox.mkdir()
    logs.mkdir()
    (logs / "events.jsonl").touch()
    (logs / "incidents.jsonl").touch()

    detector = DetectionEngine(
        incident_log=str(logs / "incidents.jsonl"),
        sandbox_path=str(sandbox)
    )
    return detector, sandbox, logs

def test_explanation_generation(detector_env):
    detector, sandbox, logs = detector_env

    # Trigger a rule (R001: mod_count >= 20)
    for i in range(21):
        f = sandbox / f"file_{i}.txt"
        f.write_text("test")
        detector.process_event({"event_type": "modified", "src_path": str(f)})

    time.sleep(0.5)

    with open(logs / "incidents.jsonl", "r") as f:
        line = f.readline()
        assert line
        incident = json.loads(line)
        assert "explanation" in incident
        assert "modifications" in incident["explanation"]

def test_deduplication_logic(detector_env):
    detector, sandbox, logs = detector_env

    # Trigger first alert
    for i in range(21):
        f = sandbox / f"file_{i}.txt"
        f.write_text("test")
        detector.process_event({"event_type": "modified", "src_path": str(f)})

    time.sleep(0.5)

    # Trigger second alert immediately
    for i in range(21):
        f = sandbox / f"file_{i+100}.txt"
        f.write_text("test")
        detector.process_event({"event_type": "modified", "src_path": str(f)})

    time.sleep(0.5)

    with open(logs / "incidents.jsonl", "r") as f:
        incidents = f.readlines()
        # Should only have 1 incident due to deduplication
        assert len(incidents) == 1

def test_ratio_rules(detector_env):
    detector, sandbox, logs = detector_env

    # R004: High Rename-to-Mod Ratio (>= 0.7)
    # 10 renames, 10 mods -> ratio 1.0
    for i in range(10):
        f1 = sandbox / f"src_{i}.txt"
        f2 = sandbox / f"dst_{i}.txt"
        f1.write_text("test")
        detector.process_event({"event_type": "modified", "src_path": str(f1)})
        detector.process_event({"event_type": "moved", "src_path": str(f1), "dest_path": str(f2)})

    time.sleep(0.5)

    with open(logs / "incidents.jsonl", "r") as f:
        lines = f.readlines()
        assert any("R004" in line for line in lines)
