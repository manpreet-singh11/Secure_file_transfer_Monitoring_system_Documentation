import hashlib
import os

# In-memory store for hashes
file_hashes = {}

# Hashes of sensitive files
sensitive_hashes = {}

def calculate_hash(file_path):
    if not os.path.isfile(file_path):
        return None
    sha256 = hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            while chunk := f.read(4096):
                sha256.update(chunk)
        return sha256.hexdigest()
    except Exception:
        return None

def store_hash(file_path):
    h = calculate_hash(file_path)
    if h:
        file_hashes[file_path] = h

def check_integrity(file_path):
    if file_path not in file_hashes:
        return "NEW"
    current_hash = calculate_hash(file_path)
    if not current_hash:
        return "ERROR"
    return "CHANGED" if current_hash != file_hashes[file_path] else "UNCHANGED"

def remove_hash(file_path):
    if file_path in file_hashes:
        del file_hashes[file_path]

def preload_hashes(directories):
    """Preload existing files to track baseline integrity"""
    for dir_path in directories:
        if os.path.isdir(dir_path):
            for root, _, files in os.walk(dir_path):
                for file in files:
                    store_hash(os.path.join(root, file))

def preload_sensitive_hashes(directories):
    """Preload hashes for sensitive/confidential files"""
    for dir_path in directories:
        if os.path.isdir(dir_path):
            for root, _, files in os.walk(dir_path):
                for file in files:
                    path = os.path.join(root, file)
                    h = calculate_hash(path)
                    if h:
                        sensitive_hashes[h] = path

def is_sensitive_file(file_path):
    h = calculate_hash(file_path)
    if not h:
        return None
    return sensitive_hashes.get(h)
