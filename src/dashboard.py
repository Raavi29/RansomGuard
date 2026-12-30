from flask import Flask, render_template, abort
import json
import os
import sys
from pathlib import Path

# `python src/dashboard.py` puts src/ on the import path, not the repo root the "src." imports need.
if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.evidence import IntegrityVerifier

app = Flask(__name__)

# Configuration
INCIDENTS_LOG = Path("logs/incidents.jsonl")
EVENTS_LOG = Path("logs/events.jsonl")
EVIDENCE_BASE = Path("data/evidence")

def safe_path(base_dir: Path, user_path: str) -> Path:
    """Validates that the requested path is within the base directory to prevent traversal."""
    # Use resolve() to handle '..' and symlinks
    try:
        base = base_dir.resolve()
        resolved = (base / user_path).resolve()
    except Exception:
        abort(400)

    if not resolved.is_relative_to(base):
        abort(403)
    return resolved

@app.route('/')
def index():
    incidents = []
    if INCIDENTS_LOG.exists():
        with open(INCIDENTS_LOG, 'r') as f:
            for line in f:
                try:
                    incidents.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    return render_template('index.html', incidents=incidents[::-1])

@app.route('/incident/<incident_id>')
def incident_detail(incident_id):
    if not INCIDENTS_LOG.exists():
        abort(404)

    # Find the specific incident
    target = None
    with open(INCIDENTS_LOG, 'r') as f:
        for line in f:
            try:
                inc = json.loads(line)
                if inc['incident_id'] == incident_id:
                    target = inc
                    break
            except json.JSONDecodeError:
                continue

    if not target:
        abort(404)

    return render_template('incident_detail.html', incident=target)

@app.route('/evidence/<incident_id>')
def evidence_detail(incident_id):
    # Path validation
    evidence_dir = safe_path(EVIDENCE_BASE, incident_id)
    if not evidence_dir.exists() or not evidence_dir.is_dir():
        abort(404)

    # 1. Incident Summary
    summary = {}
    summary_path = evidence_dir / "summary.json"
    if summary_path.exists():
        with open(summary_path, 'r') as f:
            summary = json.load(f)

    # 2. Event Timeline
    timeline = []
    timeline_path = evidence_dir / "timeline.jsonl"
    if timeline_path.exists():
        with open(timeline_path, 'r') as f:
            for line in f:
                try:
                    timeline.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

    # 3. Artifacts & Integrity
    verifier = IntegrityVerifier()
    try:
        integrity_results = verifier.verify(str(evidence_dir))
    except Exception:
        integrity_results = {"error": "Integrity verification failed"}

    # 4. Forensic Report
    report_content = ""
    report_path = evidence_dir / "report.md"
    if report_path.exists():
        with open(report_path, 'r', encoding='utf-8') as f:
            report_content = f.read()

    return render_template('evidence_detail.html',
                             summary=summary,
                             timeline=timeline,
                             integrity=integrity_results,
                             report=report_content,
                             incident_id=incident_id)

if __name__ == "__main__":
    # Bind to localhost only
    app.run(host='127.0.0.1', port=5000, debug=False)
