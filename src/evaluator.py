import json
import time
import os
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path
from dataclasses import dataclass, asdict
from typing import List, Dict, Any, Optional

# Import project components
from src.detector import DetectionEngine, Rule
from src.simulator import SafeSimulator
from src.evidence import IntegrityVerifier

@dataclass
class Scenario:
    name: str
    pattern: str # "normal", "suspicious", "confirmed", "sub_threshold"
    expected_state: Optional[str] # "CONFIRMED", "SUSPICIOUS", or None for normal
    description: str

@dataclass
class ScenarioResult:
    scenario_name: str
    detected: bool
    state: Optional[str] = None
    latency: Optional[float] = None
    integrity: bool = False
    error: Optional[str] = None

class Evaluator:
    def __init__(self, sandbox_root: str = "data/sandbox",
                 evidence_root: str = "data/evidence",
                 logs_root: str = "logs"):
        self.sandbox_root = Path(sandbox_root)
        self.evidence_root = Path(evidence_root)
        self.logs_root = Path(logs_root)
        self.incidents_log = self.logs_root / "incidents.jsonl"
        self.events_log = self.logs_root / "events.jsonl"

    def clear_logs(self):
        """Clears incident and event logs before a scenario."""
        for log in [self.incidents_log, self.events_log]:
            if log.exists():
                log.unlink()
            log.touch()

    def run_scenario(self, scenario: Scenario) -> ScenarioResult:
        """Runs a single simulation scenario and evaluates the outcome."""
        self.clear_logs()

        # Setup disposable sandbox for this scenario
        scenario_sandbox = self.sandbox_root / f"eval_{scenario.name}"
        scenario_sandbox.mkdir(parents=True, exist_ok=True)

        # Initialize Detector with the specific sandbox path for this scenario
        detector = DetectionEngine(sandbox_path=str(scenario_sandbox))

        # Start the monitor in a background thread
        from src.monitor import start_monitoring
        import threading

        def run_monitor():
            # Pass the scenario-specific sandbox and logs
            start_monitoring(str(scenario_sandbox), str(self.logs_root / "events.jsonl"), detector=detector)

        monitor_thread = threading.Thread(target=run_monitor, daemon=True)
        monitor_thread.start()

        simulator = SafeSimulator(target_dir=str(scenario_sandbox))
        simulator.create_dummy_files(50)

        start_time = datetime.now(timezone.utc).timestamp()

        # Map scenario patterns to simulator methods
        if scenario.pattern == "normal":
            simulator.simulate_normal()
        elif scenario.pattern == "suspicious":
            simulator.simulate_suspicious()
        elif scenario.pattern == "confirmed":
            simulator.simulate_confirmed()
        elif scenario.pattern == "sub_threshold":
            # Custom pattern: modify 5 files (threshold is 20)
            for i in range(5):
                f = scenario_sandbox / f"file_{i}.txt"
                if f.exists(): f.write_text("sub-threshold")

        # Give the detector a moment to process the queue
        time.sleep(5)

        # Analyze results
        detected = False
        incident_id = None
        detection_ts = None

        if self.incidents_log.exists():
            with open(self.incidents_log, 'r') as f:
                lines = f.readlines()
                if lines:
                    first_inc = json.loads(lines[0])
                    detected = True
                    incident_id = first_inc['incident_id']
                    detection_ts = datetime.fromisoformat(first_inc['timestamp']).timestamp()

        latency = (detection_ts - start_time) if detected else None

        # Check integrity if detected
        integrity = False
        if detected:
            ev_dir = self.evidence_root / incident_id
            if ev_dir.exists():
                verifier = IntegrityVerifier()
                try:
                    res = verifier.verify(str(ev_dir))
                    integrity = all(v == "PASS" for v in res.values())
                except Exception:
                    integrity = False

        # Cleanup scenario sandbox
        shutil.rmtree(scenario_sandbox, ignore_errors=True)

        state = None
        if detected:
            with open(self.incidents_log, 'r') as f:
                line = f.readline()
                if line:
                    first_inc = json.loads(line)
                    state = first_inc['state']

        return ScenarioResult(
            scenario_name=scenario.name,
            detected=detected,
            state=state,
            latency=latency,
            integrity=integrity
        )

    def calculate_metrics(self, results: List[ScenarioResult], scenarios: List[Scenario]) -> Dict[str, Any]:
        """Calculates Precision, Recall, F1 and Latency."""
        tp = 0 # Malicious correctly flagged
        fp = 0 # Normal incorrectly flagged
        tn = 0 # Normal correctly ignored
        fn = 0 # Malicious missed

        latencies = []

        for res, sce in zip(results, scenarios):
            is_malicious = sce.expected_state is not None
            was_detected = res.detected

            if is_malicious and was_detected:
                tp += 1
                if res.latency is not None: latencies.append(res.latency)
            elif not is_malicious and was_detected:
                fp += 1
            elif not is_malicious and not was_detected:
                tn += 1
            elif is_malicious and not was_detected:
                fn += 1

        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
        avg_latency = sum(latencies) / len(latencies) if latencies else 0.0

        return {
            "tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "avg_latency": avg_latency
        }

    def run_benchmark(self, scenarios: List[Scenario]):
        """Full benchmark loop."""
        results = []
        for sce in scenarios:
            print(f"Running Scenario: {sce.name}...")
            results.append(self.run_scenario(sce))

        metrics = self.calculate_metrics(results, scenarios)

        # Save JSON
        os.makedirs("reports", exist_ok=True)
        with open("reports/benchmark_results.json", "w") as f:
            json.dump({"metrics": metrics, "details": [asdict(r) for r in results]}, f, indent=4)

        # Save Markdown
        self._generate_summary(metrics, results)

        return metrics, results

    def _generate_summary(self, metrics: Dict, results: List[ScenarioResult]):
        with open("reports/evaluation_summary.md", "w") as f:
            f.write("# RansomGuard Evaluation Summary\n\n")
            f.write("## Overall Metrics\n")
            f.write(f"- **Precision:** {metrics['precision']:.2f}\n")
            f.write(f"- **Recall:** {metrics['recall']:.2f}\n")
            f.write(f"- **F1 Score:** {metrics['f1']:.2f}\n")
            f.write(f"- **Avg Detection Latency:** {metrics['avg_latency']:.2f}s\n\n")

            f.write("## Scenario Breakdown\n")
            f.write("| Scenario | Expected | Detected | State | Latency | Integrity |\n")
            f.write("| --- | --- | --- | --- | --- | --- |\n")
            for res in results:
                lat = f"{res.latency:.2f}s" if res.latency else "N/A"
                intg = "PASS" if res.integrity else "FAIL"
                f.write(f"| {res.scenario_name} | {'Malicious' if res.detected else 'Normal'} | {res.detected} | {res.state} | {lat} | {intg} |\n")

if __name__ == "__main__":
    # Define Scenarios
    scenarios = [
        Scenario("Normal Activity", "normal", None, "Low volume sporadic changes"),
        Scenario("Sub-threshold", "sub_threshold", None, "Modifications below threshold"),
        Scenario("Suspicious Burst", "suspicious", "SUSPICIOUS", "High volume modifications"),
        Scenario("Confirmed Ransomware", "confirmed", "CONFIRMED", "Rapid rename/modify loop"),
    ]

    evaluator = Evaluator()
    metrics, results = evaluator.run_benchmark(scenarios)
    print("Benchmark complete. Results saved to reports/")
