import os
import json
import shutil
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple

class IntegrityVerifier:
    """Verifies the integrity of collected evidence against the manifest."""

    @staticmethod
    def verify(evidence_dir: str) -> Dict[str, str]:
        """
        Reads manifest.json and re-hashes artifacts.
        Returns a map of file_path -> "PASS", "FAIL", or "MISSING".
        """
        evidence_path = Path(evidence_dir)
        manifest_path = evidence_path / "manifest.json"

        if not manifest_path.exists():
            raise FileNotFoundError(f"Manifest not found in {evidence_dir}")

        with open(manifest_path, 'r', encoding='utf-8') as f:
            manifest = json.load(f)

        results = {}
        for entry in manifest.get("artifacts", []):
            rel_path = entry["path"]
            expected_hash = entry["sha256"]
            full_path = evidence_path / rel_path

            if not full_path.exists():
                results[rel_path] = "MISSING"
                continue

            # Calculate current hash
            sha256_hash = hashlib.sha256()
            try:
                with open(full_path, "rb") as f:
                    for byte_block in iter(lambda: f.read(4096), b""):
                        sha256_hash.update(byte_block)

                current_hash = sha256_hash.hexdigest()
                results[rel_path] = "PASS" if current_hash == expected_hash else "FAIL"
            except Exception:
                results[rel_path] = "ERROR"

        return results

class EvidenceCollector:
    """Collects forensic artifacts associated with a specific incident."""

    def __init__(self, sandbox_path: str, event_log_path: str = "logs/events.jsonl",
                 evidence_base_path: str = "data/evidence/", baseline_path: str = "data/baseline/"):
        self.sandbox_path = Path(sandbox_path).absolute()
        self.event_log_path = Path(event_log_path)
        self.evidence_base_path = Path(evidence_base_path)
        self.baseline_path = Path(baseline_path)

    def collect(self, incident: Any):
        """
        Assembles a forensic evidence package for the given incident.
        """
        # Handle both dataclass and dict
        inc_id = incident.incident_id if hasattr(incident, 'incident_id') else incident['incident_id']
        inc_ts = incident.timestamp if hasattr(incident, 'timestamp') else incident['timestamp']

        evidence_dir = self.evidence_base_path / inc_id
        evidence_dir.mkdir(parents=True, exist_ok=True)

        # 1. Collect Summary
        summary_data = incident.__dict__ if hasattr(incident, '__dict__') else incident
        # Ensure it's a dict for json.dump
        if not isinstance(summary_data, dict):
            import dataclasses
            summary_data = dataclasses.asdict(incident)

        summary_path = evidence_dir / "summary.json"
        with open(summary_path, 'w', encoding='utf-8') as f:
            json.dump(summary_data, f, indent=4)

        # 2. Collect Timeline
        affected_files = self._get_affected_files(inc_ts)
        timeline_path = evidence_dir / "timeline.jsonl"
        self._collect_timeline(inc_ts, affected_files, timeline_path)

        # 3. Collect Artifacts
        artifacts_dir = evidence_dir / "artifacts"
        artifacts_dir.mkdir(exist_ok=True)

        artifact_hashes = {}
        for file_path in affected_files:
            abs_path = Path(file_path).absolute()
            # Safety check: No symlinks outside sandbox
            try:
                resolved_path = abs_path.resolve()
                if not resolved_path.is_relative_to(self.sandbox_path):
                    continue

                if resolved_path.exists() and resolved_path.is_file():
                    rel_name = resolved_path.relative_to(self.sandbox_path)
                    dest_path = artifacts_dir / rel_name
                    dest_path.parent.mkdir(parents=True, exist_ok=True)

                    shutil.copy2(resolved_path, dest_path)

                    with open(resolved_path, "rb") as f:
                        file_hash = hashlib.sha256(f.read()).hexdigest()

                    artifact_hashes[str(rel_name)] = {
                        "sha256": file_hash,
                        "size": resolved_path.stat().st_size,
                        "timestamp": datetime.fromtimestamp(resolved_path.stat().st_mtime, timezone.utc).isoformat()
                    }
                else:
                    rel_name = abs_path.relative_to(self.sandbox_path) if abs_path.is_relative_to(self.sandbox_path) else str(abs_path)
                    artifact_hashes[str(rel_name)] = {"status": "MISSING"}
            except Exception as e:
                rel_name = str(abs_path.relative_to(self.sandbox_path)) if abs_path.is_relative_to(self.sandbox_path) else str(abs_path)
                artifact_hashes[str(rel_name)] = {"error": str(e)}

        # 4. Save Hashes
        hashes_path = evidence_dir / "hashes.json"
        with open(hashes_path, 'w', encoding='utf-8') as f:
            json.dump(artifact_hashes, f, indent=4)

        # 5. Generate Manifest
        self._generate_manifest(evidence_dir)

        # 6. Generate Report
        self._generate_report(incident, artifact_hashes, evidence_dir)

    def _get_affected_files(self, incident_ts: str) -> set:
        """Identifies files affected in the window leading up to the incident."""
        affected = set()
        try:
            with open(self.event_log_path, 'r') as f:
                for line in f:
                    event = json.loads(line)
                    ts = datetime.fromisoformat(event['timestamp'])
                    inc_ts = datetime.fromisoformat(incident_ts)
                    # Window: 60s before incident
                    if 0 <= (inc_ts - ts).total_seconds() <= 60:
                        # dest_path is null in the log for everything except renames
                        for key in ('src_path', 'dest_path'):
                            if event.get(key):
                                affected.add(event[key])
        except FileNotFoundError:
            pass
        return affected

    def _collect_timeline(self, incident_ts: str, affected_files: set, output_path: Path):
        """Filters event log for relevant activities."""
        try:
            with open(self.event_log_path, 'r') as f_in, open(output_path, 'w', encoding='utf-8') as f_out:
                for line in f_in:
                    event = json.loads(line)
                    ts = datetime.fromisoformat(event['timestamp'])
                    inc_ts = datetime.fromisoformat(incident_ts)
                    if 0 <= (inc_ts - ts).total_seconds() <= 60:
                        if event.get('src_path') in affected_files or event.get('dest_path') in affected_files:
                            f_out.write(line)
        except FileNotFoundError:
            pass

    def _generate_manifest(self, evidence_dir: Path):
        """Creates an integrity manifest of the entire package."""
        manifest = {"incident_id": evidence_dir.name, "artifacts": []}

        for root, _, files in os.walk(evidence_dir):
            for file in files:
                if file == "manifest.json":
                    continue
                full_path = Path(root) / file
                rel_path = full_path.relative_to(evidence_dir)

                sha256_hash = hashlib.sha256()
                with open(full_path, "rb") as f:
                    for byte_block in iter(lambda: f.read(4096), b""):
                        sha256_hash.update(byte_block)

                manifest["artifacts"].append({
                    "path": str(rel_path),
                    "sha256": sha256_hash.hexdigest(),
                    "size": full_path.stat().st_size
                })

        with open(evidence_dir / "manifest.json", 'w', encoding='utf-8') as f:
            json.dump(manifest, f, indent=4)

    def _generate_report(self, incident: Any, artifact_hashes: Dict, evidence_dir: Path):
        """Generates a human-readable markdown report."""
        inc_id = incident.incident_id if hasattr(incident, 'incident_id') else incident['incident_id']
        severity = incident.severity if hasattr(incident, 'severity') else incident['severity']
        details = incident.details if hasattr(incident, 'details') else incident['details']

        baseline_status = "Unavailable"
        if self.baseline_path.exists() and any(self.baseline_path.iterdir()):
            baseline_status = "Available"

        report = [
            f"# Forensic Incident Report: {inc_id}",
            f"\n**Collection Timestamp:** {datetime.now(timezone.utc).isoformat()}",
            f"**Incident Severity:** {severity}",
            f"**Triggering Rule:** {details}",
            f"\n## Evidence Summary",
            f"- **Baseline State:** {baseline_status}",
            f"- **Artifacts Collected:** {len(artifact_hashes)}",
            f"\n## Collected Artifacts",
            "| File Path | Status | Hash (Prefix) |",
            "| --- | --- | --- |"
        ]

        for path, info in artifact_hashes.items():
            status = "Collected" if "sha256" in info else info.get("status", "Error")
            h = info.get("sha256", "N/A")
            report.append(f"| {path} | {status} | `{h[:16]}...` |")

        report.append("\n\n**Note:** This report was automatically generated by RansomGuard Forensic Module.")

        with open(evidence_dir / "report.md", 'w', encoding='utf-8') as f:
            f.write("\n".join(report))
