import os
import time
import pytest
from PIL import Image
from crypto.stego import hide, extract
from lab.common import lab_target, lab_ports
from lab.lockout_comparison import compare


def test_lab_scope_and_lockout_comparison():
    for address in ("127.0.0.1", "10.1.2.3", "172.16.3.4", "192.168.56.10"):
        assert lab_target(address) == address
    for address in ("8.8.8.8", "169.254.1.1", "224.0.0.1", "0.0.0.0", "::1"):
        with pytest.raises(ValueError): lab_target(address)
    assert lab_ports("8443,9444,8443") == [8443, 9444]
    with pytest.raises(ValueError): lab_ports("0,65536")
    assert compare()["results"][1]["incorrect_attempts"][-1]["status"] == 429


def test_lsb_tiny_images(tmp_path):
    source, target = tmp_path / "tiny.png", tmp_path / "out.png"
    Image.new("RGB", (1, 1)).save(source)
    with pytest.raises(ValueError): hide(source, target, b"")
    with pytest.raises(ValueError): extract(source)
    Image.new("RGB", (38, 1)).save(source)
    hide(source, target, b"")
    assert extract(target) == b""


def test_designer_and_background_key_generation(tmp_path, monkeypatch, qt_app):
    from PyQt5.QtWidgets import QFileDialog, QInputDialog
    from PyQt5.QtTest import QTest
    from ui.desktop import VaultWindow
    window = VaultWindow()
    errors = []
    monkeypatch.setattr(window, "error", errors.append)
    assert window.tabs.count() == 4
    assert window.filesTable.columnCount() == 4
    path = tmp_path / "generated.vaultkey"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (str(path), ""))
    monkeypatch.setattr(QInputDialog, "getText", lambda *a, **k: ("long key passphrase", True))
    window.generate()
    deadline = time.monotonic() + 15
    while window.worker and time.monotonic() < deadline: QTest.qWait(10)
    assert not errors and window.worker is None
    assert window.bundle is not None and path.exists()
    assert "SHA-256" in window.fingerprintLabel.text()
    window.show(); qt_app.processEvents()
    assert window.grab().width() > 0
    window.close()


def test_desktop_login_transfer_trust_share_revoke(live_server, tmp_path, monkeypatch, qt_app):
    from PyQt5.QtWidgets import QFileDialog, QMessageBox
    from PyQt5.QtTest import QTest
    from crypto.keys import KeyBundle, fingerprint
    from ui.desktop import VaultWindow
    from network.client import VaultClient
    from web.services import VaultError
    monkeypatch.chdir(tmp_path)
    window = VaultWindow(live_server["url"], live_server["ca"], str(live_server["root"] / "ui-info.json"))
    import json
    (live_server["root"] / "ui-info.json").write_text(json.dumps(live_server["info"]))
    errors = []
    monkeypatch.setattr(window, "error", errors.append)
    window.set_bundle(KeyBundle.generate())
    def wait():
        deadline = time.monotonic() + 20
        while window.worker and time.monotonic() < deadline: QTest.qWait(10)
        assert window.worker is None and not errors, errors
    window.usernameEdit.setText("guiuser"); window.passwordEdit.setText("Correct lab password 123!")
    window.login(register=True); wait()
    assert window.client.username == "guiuser"
    source = tmp_path / "ui-input.txt"; source.write_bytes(b"GUI transfer" * 30000)
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *a, **k: (str(source), ""))
    window.upload(); wait()
    window.refresh(); wait()
    assert window.filesTable.rowCount() == 1
    window.filesTable.selectRow(0)
    file_id = window.selected_file()
    output = tmp_path / "ui-output.txt"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (str(output), ""))
    window.download(); wait()
    assert output.read_bytes() == source.read_bytes()
    recipient = VaultClient(live_server["url"], live_server["ca"], live_server["info"], KeyBundle.generate(), tmp_path / "bob-trust.json")
    recipient.register("bob", "Correct lab password 123!")
    try:
        window.recipientEdit.setText("bob")
        monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: QMessageBox.Yes)
        window.trust(); wait()
        assert window.client.public_key("bob") == recipient.bundle.public()
        window.share(); wait()
        recipient.trust("guiuser", fingerprint(window.bundle.public()))
        recipient.download(file_id, tmp_path / "shared-output")
        assert (tmp_path / "shared-output").read_bytes() == source.read_bytes()
        window.revoke(); wait()
        with pytest.raises(VaultError): recipient.download(file_id, tmp_path / "revoked-output")
        window.show(); qt_app.processEvents()
        window.grab().save(str(tmp_path / "desktop.png"))
        window.logout(); wait()
        assert window.client is None
    finally:
        recipient.close(); window.close()
