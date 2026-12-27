import json
import logging
import socketserver
import threading
from cryptography.exceptions import InvalidSignature, InvalidTag
from crypto.keys import b64, unb64
from .protocol import server_handshake
from web.services import VaultError

log = logging.getLogger(__name__)


class VaultHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(30)
        try:
            channel = server_handshake(self.request, self.server.identity)
            auth = channel.receive()
            if auth.get("action") != "auth": raise VaultError("Cần xác thực phiên.", 401)
            token = auth.get("token", "")
            try: self.server.service.authenticate(token)
            except VaultError as exc:
                channel.send({"ok": False, "error": str(exc), "status": exc.status})
                return
            channel.send({"ok": True, "result": {"authenticated": True}})
            while True:
                request = channel.receive()
                try:
                    user = self.server.service.authenticate(token)["username"]
                    result = self.dispatch(user, request)
                    channel.send({"ok": True, "result": result})
                except VaultError as exc:
                    channel.send({"ok": False, "error": str(exc), "status": exc.status})
                except (ValueError, KeyError, TypeError):
                    channel.send({"ok": False, "error": "Yêu cầu không hợp lệ.", "status": 400})
        except (ConnectionError, OSError, ValueError, KeyError, TypeError, VaultError, InvalidSignature, InvalidTag):
            # Do not log tokens, payloads or raw exceptions containing user data.
            log.debug("Socket session closed")
        except Exception:
            log.exception("Socket handler failed")

    def dispatch(self, user, request):
        service, action = self.server.service, request.get("action")
        if action == "begin": return service.begin_upload(user, request["record"])
        if action == "put": return service.put_chunk(user, request["file_id"], request["index"], unb64(request["data"]))
        if action == "finish": return service.finish_upload(user, request["file_id"])
        if action == "record": return service.get_record(user, request["file_id"])
        if action == "get": return {"data": b64(service.get_chunk(user, request["file_id"], request["index"]))}
        raise VaultError("Lệnh socket không được hỗ trợ.")


class VaultSocketServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, address, service, identity):
        self.service, self.identity = service, identity
        self.slots = threading.BoundedSemaphore(32)
        super().__init__(address, VaultHandler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try: super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try: super().process_request_thread(request, client_address)
        finally: self.slots.release()
