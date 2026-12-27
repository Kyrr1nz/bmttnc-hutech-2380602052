import argparse
import json
from pathlib import Path
import sys
from PyQt5 import uic
from PyQt5.QtCore import QThread, pyqtSignal
from PyQt5.QtWidgets import (QApplication, QMainWindow, QFileDialog, QInputDialog, QLineEdit,
                             QMessageBox, QPushButton, QTableWidgetItem, QHeaderView)
from crypto.keys import KeyBundle, fingerprint, validate_public
from crypto.vault import sign_file, verify_file
from crypto import stego
from network.client import VaultClient


class Worker(QThread):
    result = pyqtSignal(object)
    failed = pyqtSignal(str)

    def __init__(self, operation):
        super().__init__()
        self.operation = operation

    def run(self):
        try: self.result.emit(self.operation())
        except Exception as exc: self.failed.emit(str(exc) or type(exc).__name__)


class VaultWindow(QMainWindow):
    def __init__(self, url="https://localhost:8443", ca="data/cert.pem", server_info="data/server-info.json"):
        super().__init__()
        uic.loadUi(str(Path(__file__).with_name("main.ui")), self)
        self.bundle = self.client = self.worker = None
        self.urlEdit.setText(url); self.caEdit.setText(ca); self.infoEdit.setText(server_info)
        header = self.filesTable.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeToContents)
        header.setSectionResizeMode(0, QHeaderView.Stretch)
        self.statusLog.document().setMaximumBlockCount(300)
        actions = {"generateButton": self.generate, "importButton": self.import_key, "exportButton": self.export_key,
                   "publicButton": self.export_public, "signButton": self.sign, "verifyButton": self.verify,
                   "registerButton": lambda: self.login(True), "loginButton": self.login, "logoutButton": self.logout,
                   "refreshButton": self.refresh, "uploadButton": self.upload, "downloadButton": self.download,
                   "trustButton": self.trust, "shareButton": self.share, "revokeButton": self.revoke,
                   "hideTextButton": lambda: self.hide(False), "hideBackupButton": lambda: self.hide(True),
                   "extractButton": self.extract}
        for name, action in actions.items():
            getattr(self, name).clicked.connect(lambda checked=False, fn=action: self.invoke(fn))
        self.log("Sẵn sàng. Sinh hoặc nhập khóa ở tab 1; đăng nhập ở tab 2.")

    def invoke(self, fn):
        try: fn()
        except Exception as exc: self.error(str(exc))

    def log(self, message): self.statusLog.appendPlainText(message)

    def error(self, message):
        self.log("Lỗi: " + message)
        QMessageBox.warning(self, "Không thể thực hiện", message)

    def run_task(self, operation, done=None):
        if self.worker: raise ValueError("Một tác vụ đang chạy.")
        for button in self.findChildren(QPushButton): button.setEnabled(False)
        self.task_done, self.task_result, self.task_error = done, None, None
        self.worker = Worker(operation)
        self.worker.result.connect(lambda result: setattr(self, "task_result", result))
        self.worker.failed.connect(lambda message: setattr(self, "task_error", message))
        self.worker.finished.connect(self.task_finished)
        self.worker.start()

    def require_key(self):
        if not self.bundle: raise ValueError("Hãy sinh hoặc nhập khóa riêng trước.")
        return self.bundle

    def require_client(self):
        if not self.client or not self.client.token: raise ValueError("Hãy đăng nhập trước.")
        return self.client

    def key_change_allowed(self):
        if self.client and self.client.token: raise ValueError("Đăng xuất trước khi đổi khóa.")

    def password(self, title):
        value, ok = QInputDialog.getText(self, title, "Mật khẩu bảo vệ tệp khóa:", QLineEdit.Password)
        if not ok: return None
        return value

    def set_bundle(self, bundle):
        self.bundle = bundle
        self.fingerprintLabel.setText(f"{bundle.kind} · SHA-256 fingerprint:\n{fingerprint(bundle.public())}")
        self.log("Đã nạp khóa. Giữ bản sao tệp khóa riêng và mật khẩu ở nơi riêng biệt.")

    def generate(self):
        self.key_change_allowed()
        kind = "RSA" if self.algorithmBox.currentText().startswith("RSA") else "ECC"
        path, _ = QFileDialog.getSaveFileName(self, "Lưu khóa riêng", "identity.vaultkey", "Encrypted keys (*.vaultkey)")
        if not path: return
        password = self.password("Bảo vệ khóa mới")
        if password is None: return
        if len(password) < 10: raise ValueError("Mật khẩu khóa cần ít nhất 10 ký tự.")
        def operation():
            bundle = KeyBundle.generate(kind)
            bundle.save(path, password)
            return bundle
        self.log("Đang sinh khóa; RSA 3072 có thể mất vài giây.")
        self.run_task(operation, self.set_bundle)

    def import_key(self):
        self.key_change_allowed()
        path, _ = QFileDialog.getOpenFileName(self, "Nhập khóa riêng", "", "Encrypted keys (*.vaultkey);;All files (*)")
        if not path: return
        password = self.password("Mở khóa riêng")
        if password is not None: self.run_task(lambda: KeyBundle.load(path, password), self.set_bundle)

    def export_key(self):
        bundle = self.require_key()
        path, _ = QFileDialog.getSaveFileName(self, "Xuất khóa riêng", "identity.vaultkey", "Encrypted keys (*.vaultkey)")
        if not path: return
        password = self.password("Bảo vệ bản xuất")
        if password is not None: self.run_task(lambda: bundle.save(path, password), lambda _: self.log("Đã xuất khóa riêng có mật khẩu."))

    def export_public(self):
        bundle = self.require_key()
        path, _ = QFileDialog.getSaveFileName(self, "Xuất khóa công khai", "identity.public.json", "JSON (*.json)")
        if path:
            Path(path).write_text(json.dumps(bundle.public(), indent=2))
            self.log("Đã xuất khóa công khai và hiển thị fingerprint ở trên.")

    def sign(self):
        bundle = self.require_key()
        path, _ = QFileDialog.getOpenFileName(self, "Chọn tệp cần ký")
        if not path: return
        output, _ = QFileDialog.getSaveFileName(self, "Lưu chữ ký", path + ".sig.json", "JSON (*.json)")
        if not output: return
        def operation():
            Path(output).write_text(json.dumps(sign_file(path, bundle), indent=2))
            return "Đã ký SHA-256 của tệp."
        self.run_task(operation)

    def verify(self):
        path, _ = QFileDialog.getOpenFileName(self, "Chọn tệp cần xác minh")
        if not path: return
        signature, _ = QFileDialog.getOpenFileName(self, "Chọn chữ ký", path + ".sig.json", "JSON (*.json)")
        if not signature: return
        public_path, _ = QFileDialog.getOpenFileName(self, "Chọn khóa công khai đã xác thực của người ký", "", "JSON (*.json)")
        if not public_path: return
        public = validate_public(json.loads(Path(public_path).read_text()))
        if QMessageBox.question(self, "Xác minh danh tính người ký", "Fingerprint này có đúng với người ký không?\n" + fingerprint(public)) != QMessageBox.Yes: return
        self.run_task(lambda: verify_file(path, json.loads(Path(signature).read_text()), public),
                      lambda valid: self.log("Chữ ký và SHA-256 HỢP LỆ." if valid else "CẢNH BÁO: chữ ký hoặc nội dung KHÔNG HỢP LỆ."))

    def login(self, register=False):
        bundle = self.require_key()
        if self.client and self.client.token: raise ValueError("Hãy đăng xuất phiên hiện tại trước.")
        username, password = self.usernameEdit.text(), self.passwordEdit.text()
        client = VaultClient(self.urlEdit.text(), self.caEdit.text(), self.infoEdit.text(), bundle,
                             trust_path=Path("client-data") / (username + "-trusted.json"))
        self.passwordEdit.clear()
        def operation():
            try:
                result = client.register(username, password) if register else client.login(username, password)
                return result
            except Exception:
                client.session.close()
                raise
        def done(result):
            self.client = client
            self.sessionLabel.setText("Đã đăng nhập: " + result["username"])
            self.log("Đăng nhập thành công. Chuyển tab 3 để tải tệp.")
            self.tabs.setCurrentWidget(self.filesTab)
        self.run_task(operation, done)

    def logout(self):
        client = self.require_client()
        def done(_):
            self.client = None; self.filesTable.setRowCount(0)
            self.sessionLabel.setText("Chưa đăng nhập."); self.log("Đã đăng xuất.")
        self.run_task(client.close, done)

    def refresh(self): self.run_task(self.require_client().list_files, self.show_files)

    def show_files(self, files):
        self.filesTable.setRowCount(len(files))
        for row, item in enumerate(files):
            for col, value in enumerate((item["id"], item["owner"], item["bytes"], ", ".join(item["recipients"]))):
                self.filesTable.setItem(row, col, QTableWidgetItem(str(value)))
        self.log(f"Có {len(files)} tệp được cấp quyền.")

    def selected_file(self):
        row = self.filesTable.currentRow()
        if row < 0: raise ValueError("Chọn một hàng trong danh sách tệp.")
        return self.filesTable.item(row, 0).text()

    def upload(self):
        client = self.require_client()
        path, _ = QFileDialog.getOpenFileName(self, "Chọn tệp (tối đa 128 MiB)")
        if path:
            transport = self.transportBox.currentText()
            self.run_task(lambda: client.upload(path, transport), lambda result: self.log("Đã tải lên: " + result["file_id"] + ". Bấm Làm mới."))

    def download(self):
        client, file_id = self.require_client(), self.selected_file()
        output, _ = QFileDialog.getSaveFileName(self, "Lưu tệp đã xác minh", "downloaded-file")
        if output:
            transport = self.transportBox.currentText()
            self.run_task(lambda: client.download(file_id, output, transport), lambda meta: self.log(f"Đã kiểm tra chữ ký + GCM + SHA-256. Tệp gốc: {meta['name']} ({meta['size']} byte)."))

    def trust(self):
        client, username = self.require_client(), self.recipientEdit.text()
        if not username: raise ValueError("Nhập tên người dùng cần tin khóa.")
        def done(public):
            fp = fingerprint(public)
            if QMessageBox.question(self, "Ghim khóa công khai", f"Đã so sánh fingerprint của {username} qua kênh tin cậy?\n{fp}") == QMessageBox.Yes:
                self.run_task(lambda: client.trust(username, fp))
        self.run_task(lambda: client.public_key(username, require_trust=False), done)

    def task_finished(self):
        result, error, done = self.task_result, self.task_error, self.task_done
        self.worker.deleteLater(); self.worker = None
        for button in self.findChildren(QPushButton): button.setEnabled(True)
        if error: self.error(error)
        else: self.invoke(lambda: done(result) if done else self.log(str(result)))

    def share(self):
        client, file_id, recipient = self.require_client(), self.selected_file(), self.recipientEdit.text()
        self.run_task(lambda: client.share(file_id, recipient))

    def revoke(self):
        client, file_id, recipient = self.require_client(), self.selected_file(), self.recipientEdit.text()
        self.run_task(lambda: client.revoke(file_id, recipient))

    def hide(self, backup):
        source, _ = QFileDialog.getOpenFileName(self, "Chọn ảnh gốc PNG", "", "PNG (*.png)")
        if not source: return
        if backup:
            path, _ = QFileDialog.getOpenFileName(self, "Chọn tệp khóa ĐÃ MÃ HÓA", "", "Encrypted keys (*.vaultkey)")
            if not path: return
            obj = json.loads(Path(path).read_text())
            if obj.get("kdf") != "scrypt-32768-8-1" or "ciphertext" not in obj: raise ValueError("Cần tệp khóa đã được bảo vệ bằng mật khẩu.")
            payload = Path(path).read_bytes()
        else: payload = self.watermarkEdit.toPlainText().encode()
        output, _ = QFileDialog.getSaveFileName(self, "Lưu ảnh giấu tin", "stego.png", "PNG (*.png)")
        if output: self.run_task(lambda: stego.hide(source, output, payload), lambda _: self.log(f"Đã giấu {len(payload)} byte vào PNG."))

    def extract(self):
        source, _ = QFileDialog.getOpenFileName(self, "Chọn ảnh chứa dữ liệu", "", "PNG (*.png)")
        if not source: return
        output, _ = QFileDialog.getSaveFileName(self, "Lưu dữ liệu trích xuất", "recovered.bin")
        if output:
            def operation():
                payload = stego.extract(source)
                Path(output).write_bytes(payload)
                return f"Đã trích xuất {len(payload)} byte."
            self.run_task(operation)

    def closeEvent(self, event):
        if self.worker:
            self.log("Đang chạy tác vụ; chờ hoàn tất trước khi đóng."); event.ignore()
        else:
            if self.client: self.client.session.close()
            event.accept()


def main():
    parser = argparse.ArgumentParser(description="Ứng dụng desktop Secure File Vault")
    parser.add_argument("--url", default="https://localhost:8443")
    parser.add_argument("--ca", default="data/cert.pem")
    parser.add_argument("--server-info", default="data/server-info.json")
    args = parser.parse_args()
    app = QApplication(sys.argv[:1])
    window = VaultWindow(args.url, args.ca, args.server_info)
    window.show()
    sys.exit(app.exec_())


if __name__ == "__main__": main()
