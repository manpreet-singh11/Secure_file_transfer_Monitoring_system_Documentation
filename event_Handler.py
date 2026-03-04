from watchdog.events import FileSystemEventHandler
from detector import analyze_event

class FileEventHandler(FileSystemEventHandler):
    def on_created(self, event):
        analyze_event("CREATED", event)

    def on_modified(self, event):
        analyze_event("MODIFIED", event)

    def on_deleted(self, event):
        analyze_event("DELETED", event)

    def on_moved(self, event):
        analyze_event("MOVED", event)
