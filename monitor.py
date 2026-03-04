import time
import os
import psutil
from watchdog.observers import Observer
from event_Handler import FileEventHandler
from config import MONITORED_DIR, SENSITIVE_DIRS
from integrity import preload_sensitive_hashes

MONITOR_INTERVAL = 5
usb_observers = {}
main_observer = None

def start_folder_monitor(path):
    event_handler = FileEventHandler()
    observer = Observer()
    observer.schedule(event_handler, path, recursive=True)
    observer.start()
    return observer

def get_usb_drives():
    usb_drives = set()
    for p in psutil.disk_partitions(all=False):
        if os.name == "nt":
            if "cdrom" not in p.opts and p.fstype != "":
                if p.device.startswith(("E:", "F:", "G:", "H:", "I:", "J:")):
                    usb_drives.add(p.device)
        else:
            if "media" in p.mountpoint or "run" in p.mountpoint:
                usb_drives.add(p.mountpoint)
    return usb_drives

def start_monitor():
    global main_observer, usb_observers

    print("[*] Preloading sensitive file hashes...")
    preload_sensitive_hashes(SENSITIVE_DIRS)
    print("[+] Sensitive file fingerprints loaded")

    main_observer = start_folder_monitor(MONITORED_DIR)
    print(f"[+] Monitoring started: {MONITORED_DIR}")

    try:
        while True:
            current_usb = get_usb_drives()

            for drive in current_usb:
                if drive not in usb_observers:
                    observer = start_folder_monitor(drive + os.sep)
                    usb_observers[drive] = observer
                    print(f"[+] USB detected & monitoring started: {drive}")

            removed_usb = set(usb_observers.keys()) - current_usb
            for drive in removed_usb:
                observer = usb_observers.pop(drive)
                observer.stop()
                observer.join()
                print(f"[-] USB removed & monitoring stopped: {drive}")

            time.sleep(MONITOR_INTERVAL)

    except KeyboardInterrupt:
        print("\n[!] Stopping monitors...")
        if main_observer:
            main_observer.stop()
            main_observer.join()
        for observer in usb_observers.values():
            observer.stop()
            observer.join()
        print("[+] All monitors stopped cleanly")

if __name__ == "__main__":
    start_monitor()
