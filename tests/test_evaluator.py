import os
import pytest
import json
import time
from pathlib import Path
from src.evaluator import Evaluator, Scenario, ScenarioResult

@pytest.fixture
def evaluator_env(tmp_path):
    # Setup temporary dirs for evaluation
    sandbox = tmp_path / "sandbox"
    evidence = tmp_path / "evidence"
    logs = tmp_path / "logs"

    sandbox.mkdir()
    evidence.mkdir()
    logs.mkdir()

    # Need an actual event log file for the evaluator to read
    (logs / "events.jsonl").touch()
    (logs / "incidents.jsonl").touch()

    return Evaluator(
        sandbox_root=str(sandbox),
        evidence_root=str(evidence),
        logs_root=str(logs)
    )

def test_metric_calculations(evaluator_env):
    # Mock results to test math
    from src.evaluator import ScenarioResult

    # 2 TP, 1 FP, 1 FN
    results = [
        ScenarioResult("S1", True, "CONFIRMED", 1.0, True),
        ScenarioResult("S2", True, "SUSPICIOUS", 1.2, True),
        ScenarioResult("S3", True, "SUSPICIOUS", 1.1, True), # FP
        ScenarioResult("S4", False, None, None, False),      # FN
    ]
    scenarios = [
        Scenario("S1", "confirmed", "CONFIRMED", ""),
        Scenario("S2", "suspicious", "SUSPICIOUS", ""),
        Scenario("S3", "normal", None, ""),
        Scenario("S4", "confirmed", "CONFIRMED", ""),
    ]

    metrics = evaluator_env.calculate_metrics(results, scenarios)

    # TP=2, FP=1, FN=1
    # Precision = 2 / (2+1) = 0.666
    # Recall = 2 / (2+1) = 0.666
    # F1 = 2 * (0.66 * 0.66) / (0.66 + 0.66) = 0.66
    assert round(metrics["precision"], 2) == 0.67
    assert round(metrics["recall"], 2) == 0.67
    assert round(metrics["f1"], 2) == 0.67

def test_zero_alerts_handling(evaluator_env):
    # All normal, no detections
    results = [ScenarioResult("S1", False, None, None, False)]
    scenarios = [Scenario("S1", "normal", None, "")]

    metrics = evaluator_env.calculate_metrics(results, scenarios)
    assert metrics["precision"] == 0.0
    assert metrics["recall"] == 0.0
    assert metrics["f1"] == 0.0
    assert metrics["avg_latency"] == 0.0

def test_report_generation(evaluator_env):
    # Mock data
    metrics = {"precision": 1.0, "recall": 1.0, "f1": 1.0, "avg_latency": 0.5}
    results = [ScenarioResult("S1", True, "CONFIRMED", 0.5, True)]

    evaluator_env._generate_summary(metrics, results)

    report_path = Path("reports/evaluation_summary.md")
    assert report_path.exists()
    content = report_path.read_text()
    assert "RansomGuard Evaluation Summary" in content
    assert "S1" in content
