Testing & Verification Guide (test_scenario.md)
This guide explains how to verify that your monitoring system correctly identifies threats and generates reports.

Setup
Initialize: Ensure your monitored_data and sensitive subdirectories are created.

Start Monitor: Run python monitor.py. You should see [+] Monitoring started.

Test Scenarios
1. External Media (USB) Detection
Action: Plug in a USB flash drive.

Expected Result: The console should print [+] USB detected & monitoring started: [Drive Letter].

Verification: Copy a file from your PC to the USB. Check normal.log for the event.

2. Integrity Tamper Test
Action: Open monitored_data/sensitive/senstfile.txt, add a line of text, and save it.

Expected Result: The system should detect the change in the SHA256 hash.

Verification: Check suspicious.log. It should contain [WARNING] MODIFIED -> ... | Reasons: Integrity violation, Sensitive file modified.

3. Mass Deletion (Behavioral Test)
Action: Select and delete 4 or more files in the monitored_data folder simultaneously.

Expected Result: Because the threshold for DELETED is 3 within 10 seconds, a behavioral alert should trigger.

Verification: Check suspicious.log for Mass deleted activity detected.

4. Audit Report Generation
Action: Run python report_generator.py after performing several file operations.

Expected Result: A new file should appear in reports/audit_report.txt.

Verification: Open the report and verify that the "Total Suspicious Events" and "Integrity Violations" counters match your testing actions.