import os
import pytest
import json
import time
from pathlib import Path
from flask import Flask
from src.dashboard import app as dashboard_app

@pytest.fixture
def client():
    app = dashboard_app
    app.config['TESTING'] = True
    with app.test_client() as client:
        yield client

@pytest.fixture
def mock_data(tmp_path):
    # Setup mock logs and evidence
    logs_dir = tmp_path / "logs"
    evidence_dir = tmp_path / "evidence"
    logs_dir.mkdir()
    evidence_dir.mkdir()

    inc_log = logs_dir / "incidents.jsonl"
    inc_id = "test-inc-123"
    with open(inc_log, "w") as f:
        f.write(json.dumps({
            "incident_id": inc_id,
            "timestamp": "2026-10-10T12:00:00Z",
            "state": "CONFIRMED",
            "rule_id": "R003",
            "measured_value": 50,
            "threshold_value": 30,
            "severity": "CONFIRMED",
            "details": "Mass file impact"
        }) + "\n")

    # Mock evidence package
    pkg_dir = evidence_dir / inc_id
    pkg_dir.mkdir()
    (pkg_dir / "summary.json").write_text(json.dumps({"incident_id": inc_id}))
    (pkg_dir / "timeline.jsonl").write_text(json.dumps({"timestamp": "...", "event_type": "mod", "src_path": "..."}) + "\n")
    (pkg_dir / "report.md").write_text("# Report\nIncident details here")

    # Mock manifest
    (pkg_dir / "manifest.json").write_text(json.dumps({
        "incident_id": inc_id,
        "artifacts": [{"path": "summary.json", "sha256": "fake", "size": 10}]
    }))

    # Monkeypatch the paths in the app
    import src.dashboard
    src.dashboard.INCIDENTS_LOG = inc_log
    src.dashboard.EVIDENCE_BASE = evidence_dir

    return {
        "inc_id": inc_id,
        "logs": logs_dir,
        "evidence": evidence_dir
    }

def test_index_page(client, mock_data):
    response = client.get('/')
    assert response.status_code == 200
    assert b"test-inc-123" in response.data

def test_incident_detail_page(client, mock_data):
    response = client.get(f"/incident/{mock_data['inc_id']}")
    assert response.status_code == 200
    assert b"Mass file impact" in response.data

def test_evidence_detail_page(client, mock_data):
    response = client.get(f"/evidence/{mock_data['inc_id']}")
    assert response.status_code == 200
    assert b"Incident Summary" in response.data
    assert b"Forensic Report" in response.data

def test_path_traversal_protection(client, mock_data):
    # Attempt to access /etc/passwd via incident_id
    response = client.get('/evidence/../../etc/passwd')
    # A 403 (Forbidden) or 404 (Not Found) both indicate the traversal was blocked.
    # The priority is that it's not a 200 OK.
    assert response.status_code in [403, 404]

def test_malformed_log_handling(client, mock_data):
    # Add a malformed line to the log
    with open(mock_data["logs"] / "incidents.jsonl", "a") as f:
        f.write("NOT JSON\n")

    response = client.get('/')
    assert response.status_code == 200 # Should still load other incidents
