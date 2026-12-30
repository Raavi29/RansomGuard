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
    explanation: str # Added for Phase 6

class DetectionEngine:
    def __init__(self, config: Optional[Dict[str, Any]] = None, incident_log: str = "logs/incidents.jsonl", sandbox_path: str = "data/sandbox/",
                 event_log: Optional[str] = None, evidence_base: str = "data/evidence/"):
        self.incident_log = incident_log
        self.sandbox_path = sandbox_path

        # Default Configuration - Enhanced for Phase 6
        if config is None:
            self.config = {
                "rules": [
                    Rule("R001", "High volume of modifications", "mod_count", 20, 60, "SUSPICIOUS"),
                    Rule("R002", "Rapid renaming of files", "rename_count", 15, 60, "SUSPICIOUS"),
                    Rule("R003", "Mass file impact", "distinct_files_affected", 30, 60, "CONFIRMED"),
                    # New: Ratio-based rules to distinguish benign bulk activity
                    Rule("R004", "High Rename-to-Mod Ratio", "rename_mod_ratio", 0.7, 60, "CONFIRMED"),
                    Rule("R005", "High Delete-to-Mod Ratio", "del_mod_ratio", 0.5, 60, "CONFIRMED"),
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
            event_log_path=event_log or (self.incident_log if "events" in self.incident_log else "logs/events.jsonl"),
            evidence_base_path=evidence_base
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
                event = self.event_queue.get(timeout=1.0)
                self._analyze(event)
                self.event_queue.task_done()
            except queue.Empty:
                continue

    def _analyze(self, event: Dict[str, Any]):
        with self._lock:
            now = datetime.now(timezone.utc).timestamp()
            self.window_data.append((now, event))

            max_window = max(r.window_seconds for r in self.config["rules"])
            while self.window_data and now - self.window_data[0][0] > max_window:
                self.window_data.popleft()

            triggered_rules = []
            for rule in self.config["rules"]:
                rule_events = [
                    e for timestamp, e in self.window_data
                    if now - timestamp <= rule.window_seconds
                ]
                value = self._get_feature_value(rule.feature_name, rule_events)
                if value >= rule.threshold:
                    triggered_rules.append((rule, value, rule_events))

            if not triggered_rules:
                return

            # Select the strongest triggered rule before applying deduplication.
            rule, value, rule_events = max(
                triggered_rules,
                key=lambda item: (
                    item[0].severity == "CONFIRMED",
                    item[1] / item[0].threshold if item[0].threshold else 0
                )
            )

            explanation = self._generate_explanation(rule, value, rule_events)
            last_time = self.last_alert_time.get("global", 0)

            if now - last_time < self.config["deduplication_window"]:
                if (
                    rule.severity == "CONFIRMED"
                    and self.last_alert_time.get("severity") != "CONFIRMED"
                ):
                    self._upgrade_existing_alert(rule, value, explanation)
                return

            self._handle_alert(rule, value, now, explanation)

    def _get_feature_value(self, feature_name: str, events: List[Dict]) -> float:
        """Calculates a specific feature from a list of events."""
        mod_count = sum(1 for e in events if e.get('event_type') == 'modified')
        rename_count = sum(1 for e in events if e.get('event_type') == 'moved')
        del_count = sum(1 for e in events if e.get('event_type') == 'deleted')

        if feature_name == "distinct_files_affected":
            return len({e.get('src_path') for e in events if e.get('src_path')})
        if feature_name == "mod_count":
            return float(mod_count)
        if feature_name == "rename_count":
            return float(rename_count)
        if feature_name == "del_count":
            return float(del_count)
        if feature_name == "rename_mod_ratio":
            return rename_count / mod_count if mod_count > 0 else 0.0
        if feature_name == "del_mod_ratio":
            return del_count / mod_count if mod_count > 0 else 0.0
        if feature_name == "event_freq":
            return len(events) / 60.0
        return 0.0

    def _generate_explanation(self, rule: Rule, value: float, events: List[Dict]) -> str:
        """Generates a concise, human-readable reason for the alert."""
        if rule.rule_id == "R001":
            return f"Detected {int(value)} modifications in {rule.window_seconds}s, exceeding threshold of {rule.threshold}."
        if rule.rule_id == "R002":
            return f"Detected {int(value)} renames in {rule.window_seconds}s, exceeding threshold of {rule.threshold}."
        if rule.rule_id == "R003":
            return f"Detected activity affecting {int(value)} distinct files in {rule.window_seconds}s, exceeding threshold of {rule.threshold}."
        if rule.rule_id == "R004":
            return f"Rename-to-Modification ratio is {value:.2f}, exceeding the suspicious threshold of {rule.threshold}."
        if rule.rule_id == "R005":
            return f"Delete-to-Modification ratio is {value:.2f}, exceeding the suspicious threshold of {rule.threshold}."
        return f"Rule {rule.rule_id} triggered with value {value:.2f} (threshold {rule.threshold})."

    def _handle_alert(self, rule: Rule, measured_value: float, now: float, explanation: str):
        """Handles persistence of alerts and triggers evidence collection."""
        incident = Incident(
            incident_id=str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc).isoformat(),
            state="CONFIRMED" if rule.severity == "CONFIRMED" else "SUSPICIOUS",
            rule_id=rule.rule_id,
            measured_value=measured_value,
            threshold_value=rule.threshold,
            severity=rule.severity,
            details=rule.description,
            explanation=explanation
        )

        self._log_incident(incident)

        try:
            self.evidence_collector.collect(incident)
        except Exception as e:
            print(f"Forensic collection failed for {incident.incident_id}: {e}")

        self.last_alert_time["global"] = now
        self.last_alert_time["severity"] = incident.severity

    def _upgrade_existing_alert(self, rule: Rule, measured_value: float, explanation: str):
        """Upgrade the latest suspicious incident without appending a duplicate."""
        try:
            with open(self.incident_log, "r", encoding="utf-8") as f:
                lines = f.readlines()

            if not lines:
                return

            record = json.loads(lines[-1])
            if record.get("severity") != "SUSPICIOUS":
                return

            record.update({
                "state": "CONFIRMED",
                "rule_id": rule.rule_id,
                "measured_value": measured_value,
                "threshold_value": rule.threshold,
                "severity": "CONFIRMED",
                "details": rule.description,
                "explanation": explanation,
            })
            lines[-1] = json.dumps(record) + "\n"

            with open(self.incident_log, "w", encoding="utf-8") as f:
                f.writelines(lines)

            self.last_alert_time["severity"] = "CONFIRMED"
        except (OSError, ValueError) as e:
            print(f"Failed to upgrade existing incident: {e}")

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
