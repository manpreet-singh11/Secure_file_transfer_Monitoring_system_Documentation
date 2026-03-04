import os
from datetime import datetime
from config import NORMAL_LOG, SUSPICIOUS_LOG

REPORTS_DIR = "reports"
REPORT_FILE = os.path.join(REPORTS_DIR, "audit_report.txt")

def generate_audit_report():
    normal_events = 0
    suspicious_events = 0
    integrity_violations = 0
    sensitive_accesses = 0
    deleted_files = 0

    if os.path.exists(NORMAL_LOG):
        with open(NORMAL_LOG, "r") as f:
            normal_lines = [l for l in f.readlines() if l.strip()]
            normal_events = len(normal_lines)

    suspicious_lines = []
    if os.path.exists(SUSPICIOUS_LOG):
        with open(SUSPICIOUS_LOG, "r") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                suspicious_lines.append(line)
                suspicious_events += 1
                if "INTEGRITY VIOLATION" in line.upper():
                    integrity_violations += 1
                if "SENSITIVE" in line.upper():
                    sensitive_accesses += 1
                if "DELETED" in line.upper():
                    deleted_files += 1

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    report_lines = [
        "=== SECURE FILE TRANSFER MONITORING REPORT ===",
        f"Report Generated: {now}",
        "---------------------------------------------",
        f"Total Normal Events: {normal_events}",
        f"Total Suspicious Events: {suspicious_events}",
        f"Integrity Violations: {integrity_violations}",
        f"Sensitive File Accesses: {sensitive_accesses}",
        f"Deleted Files: {deleted_files}",
        "---------------------------------------------",
        "\nDETAILED SUSPICIOUS EVENTS:"
    ]

    if suspicious_lines:
        report_lines.extend(suspicious_lines)
    else:
        report_lines.append("No suspicious events detected.")

    report_lines.append("\nDETAILED NORMAL EVENTS:")
    if os.path.exists(NORMAL_LOG):
        with open(NORMAL_LOG, "r") as f:
            normal_lines = [l.strip() for l in f.readlines() if l.strip()]
            if normal_lines:
                report_lines.extend(normal_lines)
            else:
                report_lines.append("No normal events recorded.")
    else:
        report_lines.append("No normal events recorded.")

    report_lines.append("=============================================")

    os.makedirs(REPORTS_DIR, exist_ok=True)
    with open(REPORT_FILE, "w") as f:
        f.write("\n".join(report_lines))

    print(f"[+] Audit report generated: {REPORT_FILE}")

if __name__ == "__main__":
    generate_audit_report()
