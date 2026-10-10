# RansomGuard - Behavioral Ransomware Detection & Forensics

RansomGuard is a Linux-focused behavioral detection and forensic evidence project. It monitors filesystem activity, identifies suspicious patterns, and captures verifiable evidence for later analysis.

## Architecture

### 1. Behavioral Detection Engine
The system monitors a designated sandbox for bursts of activity.
- **Rolling Window**: Tracks events over a sliding window (default 60s).
- **States**: `NORMAL` $\rightarrow$ `SUSPICIOUS` $\rightarrow$ `CONFIRMED`.
- **Rules**: Triggers based on modification counts, rename bursts, or mass file impact.

### 2. Forensic Evidence Collection
When an incident is confirmed, RansomGuard automatically generates an evidence package in `data/evidence/{incident_id}/`.
- **Artifacts**: Includes a summary, filtered event timeline, affected file copies, and an integrity manifest.
- **Integrity**: Uses SHA-256 hashes to ensure that collected evidence has not been tampered with.

## Setup

1. **Prerequisites**: Python 3.10+
2. **Install Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

## Running the System

### Start Monitoring
To start the monitor, detector, and evidence collector:
```bash
python src/monitor.py
```
- Raw events: `logs/events.jsonl`
- Incidents: `logs/incidents.jsonl`
- Evidence: `data/evidence/`

### Start the Dashboard
To launch the local monitoring dashboard:
```bash
python src/dashboard.py
```
Once running, access the dashboard at: `http://127.0.0.1:5000`

### Run the Simulator
To test the detector and forensic collection:
```bash
# Initialize the sandbox with dummy files
python src/simulator.py --setup

# Simulate a "Confirmed" ransomware pattern
python src/simulator.py --pattern confirmed
```

### Verify Evidence Integrity
You can verify an evidence package using the `IntegrityVerifier` in `src/evidence.py`.
Example usage in Python:
```python
from src.evidence import IntegrityVerifier
verifier = IntegrityVerifier()
results = verifier.verify("data/evidence/<incident_id>")
print(results)
```

## Testing

Run the full test suite using pytest:
```bash
pytest tests/
```
The suite includes tests for filesystem monitoring, behavioral rules, forensic integrity, and the monitoring dashboard.

## Limitations
- **Process Identification**: The system identifies *what* is happening but not *which* process is responsible.
- **Static Thresholds**: Rules use fixed thresholds which may need tuning for different environments.
-, **No Containment**: The system is purely passive and does not block activity.
