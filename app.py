import os
import time
import math
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from collections import deque, defaultdict

# ---------- Helpers ----------

def file_entropy(path, sample_size=4096):
    try:
        with open(path, "rb") as f:
            data = f.read(sample_size)
        if not data:
            return 0

        freq = defaultdict(int)
        for b in data:
            freq[b] += 1

        entropy = 0
        length = len(data)
        for count in freq.values():
            p = count / length
            entropy -= p * math.log2(p)

        return entropy
    except:
        return 0

# ---------- Detector ----------

class RansomwareDetector(FileSystemEventHandler):
    def __init__(self, rate_limit=25, window_seconds=10):
        self.events_window = deque()
        self.rate_limit = rate_limit
        self.window_seconds = window_seconds

    def _cleanup_old_events(self):
        now = time.time()
        while self.events_window and (now - self.events_window[0] > self.window_seconds):
            self.events_window.popleft()

    def _alert(self, reason, path):
        print(f"[ALERT] {reason}\n -> {path}\n")

    def on_modified(self, event):
        if event.is_directory:
            return

        path = event.src_path
        self.events_window.append(time.time())
        self._cleanup_old_events()

        # 1️⃣ High modification rate
        if len(self.events_window) > self.rate_limit:
            self._alert("High file modification rate detected", path)

        # 2️⃣ High entropy (encryption suspected)
        entropy = file_entropy(path)
        if entropy > 7.5:  # encrypted files often ~7.8+
            self._alert(f"High entropy file (possible encryption). Entropy={entropy:.2f}", path)

    def on_moved(self, event):
        # 3️⃣ Extension changes (e.g. file.docx -> file.docx.locked)
        src, dest = event.src_path, event.dest_path
        if not event.is_directory:
            src_ext = os.path.splitext(src)[1]
            dest_ext = os.path.splitext(dest)[1]

            if src_ext and dest_ext and src_ext != dest_ext:
                self._alert(f"Suspicious extension change {src_ext} -> {dest_ext}", dest)

    def on_deleted(self, event):
        if not event.is_directory:
            self._alert("Unexpected file deletion", event.src_path)


if __name__ == "__main__":
    path_to_watch = r"D:/test_file_activity"  # change this
    print(f"Monitoring: {path_to_watch}")

    event_handler = RansomwareDetector()
    observer = Observer()
    observer.schedule(event_handler, path_to_watch, recursive=True)
    observer.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()

    observer.join()
