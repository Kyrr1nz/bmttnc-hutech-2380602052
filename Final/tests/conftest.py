import threading
import os
import pytest
from werkzeug.serving import make_server
from crypto.keys import KeyBundle
from monitor.agent import Notifier, ResourceMonitor
from network.identity import initialize, load_channel_key
from network.server import VaultSocketServer
from web.models import Store
from web.services import VaultService
from web.app import create_app

PASSWORD = "Correct lab password 123!"


@pytest.fixture(scope="session")
def qt_app():
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PyQt5.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    yield app


@pytest.fixture
def service(tmp_path):
    return VaultService(Store(tmp_path / "server"))


@pytest.fixture
def accounts(service):
    bundles, tokens = {}, {}
    for username in ("alice", "bob", "carol"):
        bundles[username] = KeyBundle.generate()
        service.register(username, PASSWORD, admin=username == "alice")
        service.publish_keys(username, bundles[username].public())
        tokens[username] = service.login(username, PASSWORD)["token"]
    return bundles, tokens


@pytest.fixture
def live_server(tmp_path):
    root = tmp_path / "live"
    info = initialize(root)
    service = VaultService(Store(root))
    socket_server = VaultSocketServer(("127.0.0.1", 0), service, load_channel_key(root))
    info["socket_port"] = socket_server.server_address[1]
    monitor = ResourceMonitor(Notifier())
    app = create_app(service, monitor, secure=True)
    http = make_server("127.0.0.1", 0, app, threaded=True,
                       ssl_context=(str(root / "cert.pem"), str(root / "tls-key.pem")))
    threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in (socket_server, http)]
    for thread in threads: thread.start()
    yield {"url": f"https://127.0.0.1:{http.server_port}", "ca": str(root / "cert.pem"),
           "info": info, "service": service, "socket": socket_server, "root": root}
    for server in (socket_server, http): server.shutdown(); server.server_close()
    for thread in threads: thread.join(timeout=5)
