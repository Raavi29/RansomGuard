import os
import time
import pytest
import json
from datetime import datetime, timezone
from src.detector import DetectionEngine, Rule

@pytest.fixture
def detector():
    # Use a temporary log file for tests
    log_file = "tests/test_incidents.jsonl"
    # Clean old logs
    if os.path.exists(log_file):
        os.remove(log_file)

    # Setup a specific config for testing
    config = {
        "rules": [
            Rule("T001", "Mod burst", "mod_count", 10, 10, "SUSPICIOUS"),
            Rule("T002", "Mass impact", "distinct_files_affected", 20, 10, "CONFIRMED"),
        ],
        "deduplication_window": 10,
    }
    engine = DetectionEngine(config=config, incident_log=log_file)
    yield engine
    engine.stop()
    if os.path.exists(log_file):
        os.remove(log_file)

def get_incidents(log_file="tests/test_incidents.jsonl"):
    if not os.path.exists(log_file):
        return []
    with open(log_file, 'r') as f:
        return [json.loads(line) for line in f]

def test_window_eviction(detector):
    # Trigger T001
    for i in range(11):
        detector.process_event({"event_type": "modified", "src_path": f"burst_{i}.txt"})

    time.sleep(0.2)
    assert len(get_incidents()) >= 1

    # Wait for window (10s) to expire
    time.sleep(11)

    # Add 1 more event. This should trigger _analyze and clean the window.
    detector.process_event({"event_type": "modified", "src_path": "final.txt"})
    time.sleep(0.2)

    # The window should now only have 1 event. No new incidents should be created
    count_before = len(get_incidents())
    detector.process_event({"event_type": "modified", "src_path": "last.txt"})
    time.sleep(0.2)
    assert len(get_incidents()) == count_before

def test_threshold_trigger(detector):
    # Trigger T001 (10 mods)
    for i in range(11):
        detector.process_event({"event_type": "modified", "src_path": f"mod_{i}.txt"})

    time.sleep(0.2)
    incidents = get_incidents()
    assert any(inc['rule_id'] == 'T001' and inc['state'] == 'SUSPICIOUS' for inc in incidents)

def test_confirmed_state(detector):
    # Trigger T002 (20 distinct files)
    for i in range(21):
        detector.process_event({"event_type": "modified", "src_path": f"file_{i}.txt"})

    time.sleep(0.5)
    incidents = get_incidents()
    assert any(inc['rule_id'] == 'T002' and inc['state'] == 'CONFIRMED' for inc in incidents)

def test_deduplication(detector):
    # Trigger T001
    for i in range(11):
        detector.process_event({"event_type": "modified", "src_path": f"mod_{i}.txt"})

    time.sleep(0.5)
    count_1 = len(get_incidents())
    assert count_1 == 1

    # The problem is that we are adding 11 events.
    # The 11th event of the first burst sets last_alert_time.
    # Then we add 11 more events.
    # If the 1st event of the second burst happens > 2s after the 11th event of the first...
    # But we sleep 0.5s.
    # Wait, if we add 11 events, and each one takes some time to process...
    # Let's just add a few events to see if it's deduped.

    for i in range(5):
        detector.process_event({"event_type": "modified", "src_path": f"burst2_{i}.txt"})

    time.sleep(0.5)
    count_2 = len(get_incidents())

    # Should not have created a new incident for T001 within the dedup window
    assert count_2 == count_1

def test_incident_persistence(detector):
    # Trigger a rule
    for i in range(11):
        detector.process_event({"event_type": "modified", "src_path": f"mod_{i}.txt"})

    time.sleep(0.2)
    incidents = get_incidents()
    assert len(incidents) > 0
    assert "incident_id" in incidents[0]
    assert "measured_value" in incidents[0]

def test_sandbox_boundary_integration(detector):
    detector.process_event({"event_type": "modified", "src_path": "/etc/passwd"})
    time.sleep(0.2)
    assert len(get_incidents()) == 0
