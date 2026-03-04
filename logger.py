from datetime import datetime
from config import NORMAL_LOG, SUSPICIOUS_LOG
import os

def _write_log(file_path, message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    os.makedirs(os.path.dirname(file_path), exist_ok=True)
    with open(file_path, "a") as f:
        f.write(f"[{timestamp}] {message}\n")

def log_normal(message):
    _write_log(NORMAL_LOG, message)

def log_suspicious(message):
    _write_log(SUSPICIOUS_LOG, message)
