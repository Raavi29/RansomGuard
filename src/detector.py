import json
import threading
import queue
import uuid
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
from collections import deque
from src.evidence import EvidenceCollector

@dataclass
class Rule:
    rule_id: str
    description: str
    feature_name: str
    threshold: float
    window_seconds: int
    severity: str  # "SUSPICIOUS", "CONFIRMED"

@dataclass
class Incident:
    incident_id: str
    timestamp: str
    state: str
    rule_id: str
    measured_value: float
    threshold_value: float
    severity: str
    details: str

class DetectionEngine:
    def __init__(self, config: Optional[Dict[str, Any]] = None, incident_log: str = "logs/incidents.jsonl", sandbox_path: str = "data/sandbox/"):
        self.incident_log = incident_log
        self.sandbox_path = sandbox_path

        # Default Configuration
        if config is None:
            self.config = {
                "rules": [
                    Rule("R001", "High volume of modifications", "mod_count", 20, 60, "SUSPICIOUS"),
                    Rule("R002", "Rapid renaming of files", "rename_count", 15, 60, "SUSPICIOUS"),
                    Rule("R003", "Mass file impact", "distinct_files_affected", 30, 60, "CONFIRMED"),
                ],
                "deduplication_window": 60,
            }
        else:
            self.config = config

        self.event_queue = queue.Queue()
        self.window_data = deque()  # Stores (timestamp, event_data)
        self.last_alert_time: Dict[str, float] = {}
        self._stop_event = threading.Event()
        self._lock = threading.Lock()

        # Evidence Collection Integration
        self.evidence_collector = EvidenceCollector(
            sandbox_path=self.sandbox_path,
            event_log_path=self.incident_log if "events" in self.incident_log else "logs/events.jsonl"
        )

        # Start the background detection thread
        self.thread = threading.Thread(target=self._run_detection_loop, daemon=True)
        self.thread.start()

    def process_event(self, event_data: Dict[str, Any]):
        """Thread-safe entry point for events from the monitor."""
        self.event_queue.put(event_data)

    def _run_detection_loop(self):
        """Background loop to process events and evaluate rules."""
        while not self._stop_event.is_set():
            try:
                # Block for a short time to avoid busy-waiting
                event = self.event_queue.get(timeout=1.0)
                self._analyze(event)
                self.event_queue.task_done()
            except queue.Empty:
                continue

    def _analyze(self, event: Dict[str, Any]):
        with self._lock:
            now = datetime.now(timezone.utc).timestamp()

            # Add new event with timestamp
            self.window_data.append((now, event))

            # 1. Evict old events
            max_window = max(r.window_seconds for r in self.config["rules"])
            while self.window_data and (now - self.window_data[0][0] > max_window):
                self.window_data.popleft()

            # 2. Evaluate Rules
            sorted_rules = sorted(self.config["rules"], key=lambda r: r.severity == "CONFIRMED", reverse=True)

            for rule in sorted_rules:
                # Filter events within this specific rule's window
                rule_events = [e for t, e in self.window_data if now - t <= rule.window_seconds]
                val = self._get_feature_value(rule.feature_name, rule_events)

                if val >= rule.threshold:
                    # Deduplication check
                    last_time = self.last_alert_time.get(rule.rule_id, 0)
                    if now - last_time >= self.config["deduplication_window"]:
                        self._handle_alert(rule, val, now)

                    # BREAK HERE regardless of whether we alerted or deduped.
                    # This prevents the same event from triggering multiple rules
                    # and ensures that once a burst is identified, we don't spam alerts.
                    break

    def _get_feature_value(self, feature_name: str, events: List[Dict]) -> float:
        """Calculates a specific feature from a list of events."""
        if feature_name == "distinct_files_affected":
            return len({e.get('src_path') for e in events if e.get('src_path')})
        if feature_name == "mod_count":
            return sum(1 for e in events if e.get('event_type') == 'modified')
        if feature_name == "rename_count":
            return sum(1 for e in events if e.get('event_type') == 'moved')
        if feature_name == "del_count":
            return sum(1 for e in events if e.get('event_type') == 'deleted')
        if feature_name == "event_freq":
            return len(events) / 60.0 # approximate
        return 0.0

    def _handle_alert(self, rule: Rule, measured_value: float, now: float):
        """Handles persistence of alerts and triggers evidence collection."""
        incident = Incident(
            incident_id=str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc).isoformat(),
            state="CONFIRMED" if rule.severity == "CONFIRMED" else "SUSPICIOUS",
            rule_id=rule.rule_id,
            measured_value=measured_value,
            threshold_value=rule.threshold,
            severity=rule.severity,
            details=rule.description
        )

        self._log_incident(incident)

        # Trigger forensic evidence collection
        try:
            self.evidence_collector.collect(incident)
        except Exception as e:
            print(f"Forensic collection failed for {incident.incident_id}: {e}")

        self.last_alert_time[rule.rule_id] = now

    def _log_incident(self, incident: Incident):
        """Appends incident record to JSONL file."""
        try:
            with open(self.incident_log, 'a', encoding='utf-8') as f:
                f.write(json.dumps(asdict(incident)) + '\n')
        except Exception as e:
            print(f"Error logging incident: {e}")

    def stop(self):
        """Gracefully stop the detection thread."""
        self._stop_event.set()
        self.thread.join(timeout=2.0)
