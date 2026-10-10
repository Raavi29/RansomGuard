import os
import time
import logging
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from src.logger import log_event
from src.detector import DetectionEngine


class RansomGuardHandler(FileSystemEventHandler):
    def __init__(self, sandbox_path, log_file, detector=None):
        self.sandbox_path = os.path.abspath(sandbox_path)
        self.log_file = log_file
        self.detector = detector

    def _is_inside_sandbox(self, path):
        return os.path.abspath(path).startswith(self.sandbox_path)

    def _process_event(self, event, event_type, src_path=None, dest_path=None):
        if event.is_directory:
            return

        # Ensure event is within the sandbox
        path_to_check = src_path or event.src_path
        if not path_to_check or not self._is_inside_sandbox(path_to_check):
            return

        event_data = {
            "event_type": event_type,
            "src_path": src_path,
            "dest_path": dest_path
        }
        log_event(self.log_file, event_data)
        if self.detector:
            self.detector.process_event(event_data)

    def on_created(self, event):
        self._process_event(event, "created", src_path=event.src_path)

    def on_modified(self, event):
        self._process_event(event, "modified", src_path=event.src_path)

    def on_deleted(self, event):
        self._process_event(event, "deleted", src_path=event.src_path)

    def on_moved(self, event):
        self._process_event(event, "moved", src_path=event.src_path, dest_path=event.dest_path)

def start_monitoring(sandbox_path, log_file, detector=None):
    # Setup logging for the monitor itself (internal errors)
    logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

    event_handler = RansomGuardHandler(sandbox_path, log_file, detector)
    observer = Observer()
    observer.schedule(event_handler, sandbox_path, recursive=True)

    logging.info(f"Monitoring started on {sandbox_path}. Logging to {log_file}")
    observer.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        logging.info("Stopping monitor...")
        observer.stop()
    observer.join()

if __name__ == "__main__":
    # Default configuration
    DEFAULT_SANDBOX = "data/sandbox/"
    DEFAULT_LOG = "logs/events.jsonl"

    # Ensure directories exist
    os.makedirs(DEFAULT_SANDBOX, exist_ok=True)
    os.makedirs(os.path.dirname(DEFAULT_LOG), exist_ok=True)

    # Initialize Detection Engine
    detector = DetectionEngine()

    start_monitoring(DEFAULT_SANDBOX, DEFAULT_LOG, detector=detector)
