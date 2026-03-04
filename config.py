import os

# Project root
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Folder to monitor
MONITORED_DIR = os.path.join(BASE_DIR, "monitored_data")

# Logs
LOG_DIR = os.path.join(BASE_DIR, "LOG_DIR")
NORMAL_LOG = os.path.join(LOG_DIR, "normal.log")
SUSPICIOUS_LOG = os.path.join(LOG_DIR, "suspicious.log")

# Directories considered sensitive/confidential
SENSITIVE_DIRS = [
    os.path.join(MONITORED_DIR, "sensitive"),
    os.path.join(MONITORED_DIR, "confidential")
]
