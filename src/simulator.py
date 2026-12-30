import os
import time
import argparse
import random
from pathlib import Path

class SafeSimulator:
    def __init__(self, target_dir="data/sandbox/sim_test/"):
        self.target_dir = Path(target_dir)
        self.target_dir.mkdir(parents=True, exist_ok=True)

    def create_dummy_files(self, count=100):
        """Populates the sandbox with target files."""
        print(f"Creating {count} dummy files in {self.target_dir}...")
        for i in range(count):
            file_path = self.target_dir / f"file_{i}.txt"
            file_path.write_text(f"Safe dummy content {i}")

    def simulate_normal(self):
        """Simulates slow, sporadic file changes."""
        print("Simulating normal activity...")
        for i in range(5):
            file_path = self.target_dir / f"normal_{i}.txt"
            file_path.write_text("Normal activity")
            time.sleep(2)

    def simulate_suspicious(self):
        """Simulates a burst of modifications."""
        print("Simulating suspicious activity (mod burst)...")
        # Modify 30 files rapidly
        for i in range(30):
            file_path = self.target_dir / f"file_{i}.txt"
            if file_path.exists():
                file_path.write_text(f"Modified content {time.time()}")
            time.sleep(0.05)

    def simulate_confirmed(self):
        """Simulates a rapid rename-then-modify pattern typical of ransomware."""
        print("Simulating confirmed activity (rename/mod burst)...")
        # Rename 40 files to .encrypted and modify them
        for i in range(40):
            src = self.target_dir / f"file_{i}.txt"
            if src.exists():
                dest = self.target_dir / f"file_{i}.encrypted"
                src.rename(dest)
                dest.write_text("Encrypted dummy content")
            time.sleep(0.02)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="RansomGuard Safe Simulator")
    parser.add_argument("--pattern", choices=["normal", "suspicious", "confirmed"],
                        help="Activity pattern to simulate")
    parser.add_argument("--setup", action="store_true", help="Create dummy files first")
    args = parser.parse_args()
    if not (args.pattern or args.setup):
        parser.error("give --setup, --pattern or both")

    sim = SafeSimulator()
    if args.setup:
        sim.create_dummy_files()

    if args.pattern == "normal":
        sim.simulate_normal()
    elif args.pattern == "suspicious":
        sim.simulate_suspicious()
    elif args.pattern == "confirmed":
        sim.simulate_confirmed()
