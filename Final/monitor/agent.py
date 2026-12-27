import json
import logging
import os
import threading
import time
from urllib.request import Request, urlopen
import psutil

log = logging.getLogger(__name__)


class Notifier:
    def __init__(self, token=None, chat_id=None, cooldown=300, clock=time.monotonic, deliver=None):
        self.token = token if token is not None else os.getenv("TELEGRAM_BOT_TOKEN", "")
        self.chat_id = chat_id if chat_id is not None else os.getenv("TELEGRAM_CHAT_ID", "")
        self.cooldown, self.clock, self.deliver = cooldown, clock, deliver
        self.last, self.global_last, self.lock = {}, float("-inf"), threading.Lock()

    def alert(self, key, message):
        if not (self.token and self.chat_id) and self.deliver is None: return False
        now = self.clock()
        with self.lock:
            if now - self.last.get(key, float("-inf")) < self.cooldown or now - self.global_last < 30:
                return False
            self.last[key], self.global_last = now, now
            # Bound memory if many distinct accounts trigger an alert.
            self.last = {k: ts for k, ts in self.last.items() if now - ts <= self.cooldown}
        if self.deliver is not None: self.deliver(message)
        else: threading.Thread(target=self._send, args=(message,), daemon=True).start()
        return True

    def _send(self, message):
        data = json.dumps({"chat_id": self.chat_id, "text": message[:1000]}).encode()
        request = Request(f"https://api.telegram.org/bot{self.token}/sendMessage", data=data,
                          headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urlopen(request, timeout=5) as response: response.read(4096)
        except Exception: log.warning("Telegram alert delivery failed (credentials redacted)")


class ResourceMonitor:
    def __init__(self, notifier, cpu_threshold=85, ram_threshold=85, interval=5):
        self.notifier, self.cpu_threshold, self.ram_threshold = notifier, cpu_threshold, ram_threshold
        self.interval, self.stop_event, self.latest = interval, threading.Event(), {}
        self.process = psutil.Process()
        self.thread = None

    def sample(self):
        try:
            connections = [{"local": str(c.laddr), "remote": str(c.raddr), "status": c.status}
                           for c in self.process.net_connections(kind="inet")]
            connection_error = None
        except (psutil.AccessDenied, psutil.Error):
            connections, connection_error = [], "Không đủ quyền đọc kết nối."
        self.latest = {"ts": time.time(), "cpu_percent": psutil.cpu_percent(),
                       "ram_percent": psutil.virtual_memory().percent,
                       "process_rss": self.process.memory_info().rss,
                       "connections": connections, "connection_error": connection_error}
        return self.latest

    def _run(self):
        consecutive = 0
        while not self.stop_event.is_set():
            item = self.sample()
            over = item["cpu_percent"] >= self.cpu_threshold or item["ram_percent"] >= self.ram_threshold
            consecutive = consecutive + 1 if over else 0
            if consecutive >= 3:
                self.notifier.alert("resource", f"Vault: CPU {item['cpu_percent']}%, RAM {item['ram_percent']}% trong 3 mẫu liên tiếp.")
            self.stop_event.wait(self.interval)

    def start(self):
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_event.set()
        if self.thread: self.thread.join(timeout=self.interval + 1)
