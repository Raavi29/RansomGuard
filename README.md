# RansomGuard - Phase 1: Safe Linux File Activity Monitor

RansomGuard is a behavioral detection and forensic evidence project for ransomware on Linux. Phase 1 focuses on a safe, testable filesystem monitoring prototype.

## Setup

1. **Prerequisites**: Python 3.10+
2. **Install Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

## Running the Monitor

To start monitoring the default sandbox directory (`data/sandbox/`):
```bash
python src/monitor.py
```
The monitor will log all file activities (create, modify, delete, move) to `logs/events.jsonl` in JSON Lines format.

## Testing

Run the test suite using pytest:
```bash
pytest tests/
```

## Design Decisions

- **Safety**: The monitor only reads filesystem events and writes logs. It performs no automated actions (containment) and requires no root privileges.
- **Scope**: Only events within `data/sandbox/` are logged.
- **Format**: JSON Lines is used for logs to ensure they are easily parseable and append-friendly.
- **Timestamps**: All logs use UTC ISO 8601 timestamps.
