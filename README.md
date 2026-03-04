 Project Overview
  TheSecure File Transfer Monitoring System is a modular defensive security toolkit designed to ensure data confidentiality and track file movements across a system and external media. 
  It provides real-time visibility into filesystem activities to mitigate risks like data exfiltration, unauthorized access, and malicious file tampering.
  2. Technical ArchitectureThe system is built with a modular Python architecture for clear separation of concerns:
  monitor.py: The main entry point.
   It manages the filesystem observer for the primary monitored directory and dynamically detects and monitors USB drives.
  integrity.py: Implements SHA256 cryptographic hashing to establish baselines and detect "Integrity violations" if a file is modified.
  behavior.py: A specialized detection module that tracks "burst" activity.
   It uses a 10-second time window to detect suspicious mass deletions, creations, or movements.
  detector.py: The logic engine that analyzes events. It classifies actions as "CRITICAL" or "WARNING" based on file sensitivity and behavioral patterns.
  report_generator.py: Automatically compiles logs into a structured audit summary, tracking metrics like total integrity violations and sensitive access attempts.
  3. Core Security FeaturesDynamic USB Monitoring: Automatically starts a new monitor whenever a USB drive is plugged in and stops it upon removal.Integrity Enforcement: Detects unauthorized content changes by comparing real-time hashes against stored baselines.
  Sensitivity Awareness: Any action involving files in the /sensitive or /confidential directories is flagged for immediate review.
  Behavioral Alerting: Flags mass activity based on the following 10-second thresholds:
  Created: 
  >5 eventsDeleted: 
  >3 eventsMoved/Modified: 
  >5 and 
  >8 events respectively.