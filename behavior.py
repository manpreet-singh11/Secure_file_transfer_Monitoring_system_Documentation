import time
from collections import defaultdict, deque

# Time window (seconds) for mass detection
TIME_WINDOW = 10

# Thresholds for suspicious burst of actions
THRESHOLDS = {
    "CREATED": 5,
    "DELETED": 3,
    "MODIFIED": 8,
    "MOVED": 5
}

# Track timestamps per action
event_tracker = defaultdict(deque)

def record_event(action):
    now = time.time()
    events = event_tracker[action]
    events.append(now)

    # Remove events outside time window
    while events and now - events[0] > TIME_WINDOW:
        events.popleft()

    # Check threshold
    return len(events) >= THRESHOLDS.get(action, 999)
