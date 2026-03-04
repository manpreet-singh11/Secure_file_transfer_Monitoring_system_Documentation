# detector.py

import os
from logger import log_normal, log_suspicious
from integrity import store_hash, check_integrity, remove_hash, is_sensitive_file
from config import SENSITIVE_DIRS
from behavior import record_event  # <-- import mass activity detector

def is_usb_path(path):
    return path and len(path) >= 2 and path[1] == ":"

def is_in_sensitive_dir(path):
    try:
        return any(os.path.commonpath([path, s]) == s for s in SENSITIVE_DIRS)
    except ValueError:
        # Different drives (e.g., USB vs main) can throw this
        return False

def analyze_event(event_type, event):
    src = getattr(event, "src_path", None)
    dest = getattr(event, "dest_path", None)
    suspicious = False
    reasons = []

    # --- CREATED ---
    if event_type == "CREATED":
        if src and is_in_sensitive_dir(src):
            suspicious = True
            reasons.append("Sensitive file created")
        store_hash(src)

    # --- MODIFIED ---
    elif event_type == "MODIFIED":
        status = check_integrity(src)
        if status == "CHANGED":
            suspicious = True
            reasons.append("Integrity violation")
            if is_in_sensitive_dir(src):
                reasons.append("Sensitive file modified")
            store_hash(src)

    # --- DELETED ---
    elif event_type == "DELETED":
        if src and is_in_sensitive_dir(src):
            suspicious = True
            reasons.append("Sensitive file deleted")
        remove_hash(src)

    # --- MOVED ---
    elif event_type == "MOVED":
        # Moving from sensitive folder
        if src and is_in_sensitive_dir(src):
            suspicious = True
            reasons.append("Sensitive file moved from sensitive folder")
        # Moving to sensitive folder
        if dest and is_in_sensitive_dir(dest):
            suspicious = True
            reasons.append("Sensitive file moved to sensitive folder")
        remove_hash(src)
        store_hash(dest)

    # --- Mass activity detection (works for all folders including USB) ---
    if record_event(event_type):
        suspicious = True
        reasons.append(f"Mass {event_type.lower()} activity detected")

    # --- Logging final decision ---
    file_path = dest if event_type == "MOVED" else src
    if suspicious:
        severity = "CRITICAL" if len(reasons) > 1 else "WARNING"
        log_suspicious(f"[{severity}] {event_type} -> {file_path} | Reasons: {', '.join(reasons)}")
    else:
        log_normal(f"{event_type} -> {file_path}")
