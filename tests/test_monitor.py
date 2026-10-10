import os
import time
import pytest
import json
from src.monitor import RansomGuardHandler
from watchdog.observers import Observer

@pytest.fixture
def temp_sandbox(tmp_path):
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    return sandbox

@pytest.fixture
def temp_log(tmp_path):
    return str(tmp_path / "events.jsonl")

@pytest.fixture
def observer(temp_sandbox, temp_log):
    handler = RansomGuardHandler(str(temp_sandbox), temp_log)
    obs = Observer()
    obs.schedule(handler, str(temp_sandbox), recursive=True)
    obs.start()
    yield obs
    obs.stop()
    obs.join()

def get_logs(log_file):
    if not os.path.exists(log_file):
        return []
    with open(log_file, 'r') as f:
        return [json.loads(line) for line in f]

def test_file_creation(observer, temp_sandbox, temp_log):
    test_file = temp_sandbox / "test.txt"
    test_file.write_text("hello")

    # Give watchdog a moment to process
    time.sleep(0.1)

    logs = get_logs(temp_log)
    assert any(l['event_type'] == 'created' and l['src_path'] == str(test_file) for l in logs)

def test_file_modification(observer, temp_sandbox, temp_log):
    test_file = temp_sandbox / "mod.txt"
    test_file.write_text("initial")
    time.sleep(0.1)

    test_file.write_text("modified")
    time.sleep(0.1)

    logs = get_logs(temp_log)
    assert any(l['event_type'] == 'modified' and l['src_path'] == str(test_file) for l in logs)

def test_file_deletion(observer, temp_sandbox, temp_log):
    test_file = temp_sandbox / "del.txt"
    test_file.write_text("to be deleted")
    time.sleep(0.1)

    test_file.unlink()
    time.sleep(0.1)

    logs = get_logs(temp_log)
    assert any(l['event_type'] == 'deleted' and l['src_path'] == str(test_file) for l in logs)

def test_file_move(observer, temp_sandbox, temp_log):
    src_file = temp_sandbox / "move_src.txt"
    src_file.write_text("moving")
    time.sleep(0.1)

    dest_file = temp_sandbox / "move_dest.txt"
    src_file.rename(dest_file)
    time.sleep(0.1)

    logs = get_logs(temp_log)
    assert any(l['event_type'] == 'moved' and l['src_path'] == str(src_file) and l['dest_path'] == str(dest_file) for l in logs)

def test_ignore_outside_sandbox(observer, tmp_path, temp_log):
    # Create a file outside the monitored sandbox
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_file = outside_dir / "outside.txt"
    outside_file.write_text("ignore me")
    time.sleep(0.1)

    logs = get_logs(temp_log)
    # Should not find any events for the outside file
    assert not any(l['src_path'] == str(outside_file) for l in logs)
