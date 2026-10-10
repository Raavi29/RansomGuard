# RansomGuard - Behavioral Ransomware Detection

RansomGuard is a Linux-focused behavioral detection and forensic evidence project. Phase 1 implemented a safe filesystem monitor. Phase 2 adds a behavioral detection engine to identify suspicious activity patterns.

## Architecture

### Behavioral Detection Engine
The detector consumes filesystem events in real-time using a producer-consumer pattern.
- **Rolling Window**: Events are tracked over a configurable sliding time window (default 60s).
- **Feature Extraction**: The engine calculates metrics including:
    - `distinct_files_affected`: Number of unique files modified/renamed/deleted.
    - `mod_count`: Number of modification events.
    - `rename_count`: Number of move/rename events.
    - `del_count`: Number of deletion events.
- **Rules Engine**: Alerts are triggered when features exceed predefined thresholds.
- **States**:
    - `NORMAL`: Activity is within normal bounds.
    - `SUSPICIOUS`: One or more thresholds exceeded.
    - `CONFIRMED`: High-severity rules triggered (e.g., mass file impact).
- **Deduplication**: Prevents alert storms by suppressing repeated alerts for the same rule within a cooldown window.

## Setup

1. **Prerequisites**: Python 3.10+
2. **Install Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

## Running the System

### Start Monitoring
To start the monitor and the detection engine:
```bash
python src/monitor.py
```
- Raw events are logged to `logs/events.jsonl`.
- Behavioral incidents are logged to `logs/incidents.jsonl`.

### Run the Simulator
To test the detector, use the safe synthetic simulator:
```bash
# Initialize the sandbox with dummy files
python src/simulator.py --setup

# Simulate a "Confirmed" ransomware pattern (rapid renames and modifications)
python src/simulator.py --pattern confirmed
```

## Testing

Run the test suite using pytest:
```bash
pytest tests/
```
The suite includes tests for:
- Rolling window eviction.
- Behavioral rule triggering.
- State transitions (Suspicious $\rightarrow$ Confirmed).
- Alert deduplication.
- Sandbox boundary enforcement.

## Limitations
- **Process Identification**: The current prototype detects *what* is happening but not *which* process is responsible.
- **Static Thresholds**: Rules use fixed thresholds which may need tuning for different environments.
- **No Containment**: The system is purely passive and does not block activity.
