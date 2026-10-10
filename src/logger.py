import json
from datetime import datetime, timezone

def log_event(log_file, event_data):
    """
    Logs a single event to a JSON Lines file.
    """
    # Ensure UTC timestamp
    event_data['timestamp'] = datetime.now(timezone.utc).isoformat()

    with open(log_file, 'a', encoding='utf-8') as f:
        f.write(json.dumps(event_data) + '\n')
