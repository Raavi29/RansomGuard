import os
import time
import pytest
import json
import shutil
from pathlib import Path
from src.detector import DetectionEngine
from src.evidence import EvidenceCollector, IntegrityVerifier

@pytest.fixture
def evidence_env(tmp_path):
    sandbox = tmp_path / "sandbox"
    evidence_dir = tmp_path / "evidence"
    logs_dir = tmp_path / "logs"

    sandbox.mkdir()
    evidence_dir.mkdir()
    logs_dir.mkdir()

    event_log = logs_dir / "events.jsonl"

    # Create some dummy files in sandbox
    for i in range(5):
        (sandbox / f"file_{i}.txt").write_text(f"content {i}")

    return {
        "sandbox": str(sandbox),
        "evidence": str(evidence_dir),
        "event_log": str(event_log)
    }

def test_package_creation(evidence_env):
    collector = EvidenceCollector(
        sandbox_path=evidence_env["sandbox"],
        event_log_path=evidence_env["event_log"],
        evidence_base_path=evidence_env["evidence"]
    )

    # Create a dummy incident
    incident = {
        "incident_id": "test-inc-123",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "state": "CONFIRMED",
        "rule_id": "R001",
        "measured_value": 25,
        "threshold_value": 20,
        "severity": "CONFIRMED",
        "details": "High volume of mods"
    }

    # Simulate some events in the log
    with open(evidence_env["event_log"], "w") as f:
        f.write(json.dumps({
            "timestamp": incident["timestamp"],
            "event_type": "modified",
            "src_path": os.path.join(evidence_env["sandbox"], "file_0.txt")
        }) + "\n")

    collector.collect(incident)

    pkg_dir = Path(evidence_env["evidence"]) / "test-inc-123"
    assert pkg_dir.exists()
    assert (pkg_dir / "summary.json").exists()
    assert (pkg_dir / "timeline.jsonl").exists()
    assert (pkg_dir / "manifest.json").exists()
    assert (pkg_dir / "report.md").exists()
    assert (pkg_dir / "artifacts/file_0.txt").exists()

def test_integrity_verification(evidence_env):
    collector = EvidenceCollector(
        sandbox_path=evidence_env["sandbox"],
        event_log_path=evidence_env["event_log"],
        evidence_base_path=evidence_env["evidence"]
    )

    incident = {
        "incident_id": "test-inc-456",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "state": "CONFIRMED",
        "rule_id": "R001",
        "measured_value": 25,
        "threshold_value": 20,
        "severity": "CONFIRMED",
        "details": "High volume of mods"
    }

    with open(evidence_env["event_log"], "w") as f:
        f.write(json.dumps({
            "timestamp": incident["timestamp"],
            "event_type": "modified",
            "src_path": os.path.join(evidence_env["sandbox"], "file_0.txt")
        }) + "\n")

    collector.collect(incident)
    pkg_dir = Path(evidence_env["evidence"]) / "test-inc-456"

    # 1. Verify PASS
    verifier = IntegrityVerifier()
    results = verifier.verify(str(pkg_dir))
    assert all(status == "PASS" for status in results.values())

    # 2. Verify FAIL (tamper with artifact)
    artifact_path = pkg_dir / "artifacts/file_0.txt"
    artifact_path.write_text("TAMPERED CONTENT")

    results_tampered = verifier.verify(str(pkg_dir))
    assert results_tampered[str(Path("artifacts/file_0.txt").relative_to(Path(".")))] == "FAIL"

def test_missing_artifact(evidence_env):
    collector = EvidenceCollector(
        sandbox_path=evidence_env["sandbox"],
        event_log_path=evidence_env["event_log"],
        evidence_base_path=evidence_env["evidence"]
    )

    incident = {
        "incident_id": "test-inc-789",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "state": "CONFIRMED",
        "rule_id": "R001",
        "measured_value": 25,
        "threshold_value": 20,
        "severity": "CONFIRMED",
        "details": "High volume of mods"
    }

    with open(evidence_env["event_log"], "w") as f:
        f.write(json.dumps({
            "timestamp": incident["timestamp"],
            "event_type": "modified",
            "src_path": os.path.join(evidence_env["sandbox"], "file_0.txt")
        }) + "\n")

    collector.collect(incident)
    pkg_dir = Path(evidence_env["evidence"]) / "test-inc-789"

    # Delete artifact
    (pkg_dir / "artifacts/file_0.txt").unlink()

    verifier = IntegrityVerifier()
    results = verifier.verify(str(pkg_dir))
    # The manifest still lists it, but it's gone
    assert any(status == "MISSING" for status in results.values())

def test_sandbox_boundary(evidence_env):
    collector = EvidenceCollector(
        sandbox_path=evidence_env["sandbox"],
        event_log_path=evidence_env["event_log"],
        evidence_base_path=evidence_env["evidence"]
    )

    # Create a file outside the sandbox
    outside_file = Path(evidence_env["evidence"]).parent / "secret.txt"
    outside_file.write_text("secret")

    incident = {
        "incident_id": "test-inc-boundary",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "state": "CONFIRMED",
        "rule_id": "R001",
        "measured_value": 25,
        "threshold_value": 20,
        "severity": "CONFIRMED",
        "details": "High volume of mods"
    }

    # Force the collector to try to collect the outside file
    # We mock the _get_affected_files to return the outside file
    import unittest.mock as mock
    with mock.patch.object(collector, '_get_affected_files', return_value={str(outside_file)}):
        collector.collect(incident)

    pkg_dir = Path(evidence_env["evidence"]) / "test-inc-boundary"
    # Verify that the outside file was NOT collected
    assert not (pkg_dir / "artifacts/secret.txt").exists()

from datetime import datetime, timezone
