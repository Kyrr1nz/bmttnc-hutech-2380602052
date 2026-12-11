"""Check PDF fidelity and run the lab's Qt buttons over local HTTP."""
import os
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from contextlib import redirect_stdout
from importlib import import_module
from io import StringIO
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory, TemporaryFile
from threading import Thread
from unittest.mock import patch

import requests
from PyQt5.QtWidgets import QApplication, QMessageBox
from werkzeug.serving import make_server


def check_pdf_sources(lab):
    reference = lab.parent / 'mau-pdf'
    for name in ['caesar_cipher.py', 'rsa_cipher.py', 'ecc_cipher.py']:
        expected = (reference / name).read_text().replace('e.message', 'str(e)')
        assert (lab / name).read_text() == expected, name
    expected = (reference / 'api.py').read_text().replace(
        'public_key, _ = rsa_cipher.load_keys()',
        '_, public_key = rsa_cipher.load_keys()',
    )
    assert (lab / 'api.py').read_text() == expected
    for name in ['cipher/ecc/ecc_cipher.py', 'cipher/ecc/__init__.py', 'cipher/rsa/__init__.py', 'requirements.txt']:
        assert (lab / name).read_text() == (reference / name).read_text(), name
    assert not (lab / 'api_client.py').exists()
    print('Passed: PDF transcriptions match, except the two documented Python/RSA corrections.')


def check_classical(dialogs):
    examples = [
        ('caesar', 'HUTECH', '4', 'LYXIGL'),
        ('vigenere', 'ATTACKATDAWN', 'LEMON', 'LXFOPVEFRNHR'),
        ('railfence', 'WEAREDISCOVEREDFLEEATONCE', '3', 'WECRLTEERDSOEEFEAOCAIVDEN'),
        ('playfair', 'HUTECH', 'MONARCHY', 'CVLKHY'),
        ('transposition', 'HUTECH', '3', 'HEUCTH'),
    ]
    for name, plain_text, key, cipher_text in examples:
        window = import_module(name + '_cipher').MyApp()
        window.ui.txt_plain_text.setText(plain_text)
        window.ui.txt_key.setText(key)
        window.ui.btn_encrypt.click()
        assert window.ui.txt_cipher_text.toPlainText() == cipher_text, name
        assert dialogs[-1] == 'Encrypted Successfully'
        window.ui.txt_plain_text.clear()
        window.ui.btn_decrypt.click()
        assert window.ui.txt_plain_text.toPlainText() == plain_text, name
        assert dialogs[-1] == 'Decrypted Successfully'
        window.close()
    print('Passed: Caesar sample and four classical cipher exercises, both directions.')


def check_signatures(dialogs):
    for algorithm in ['rsa', 'ecc']:
        window = import_module(algorithm + '_cipher').MyApp()
        window.ui.btn_gen_keys.click()
        assert dialogs[-1] == 'Keys generated successfully'
        window.ui.txt_info.setText('HUTECH University')
        window.ui.btn_sign.click()
        signature = window.ui.txt_sign.toPlainText()
        assert bytes.fromhex(signature)
        window.ui.btn_verify.click()
        assert dialogs[-1] == 'Verified Successfully'
        window.ui.txt_info.setText('changed')
        window.ui.btn_verify.click()
        assert dialogs[-1] == 'Verified Fail'
        window.ui.txt_info.setText('HUTECH University')
        replacement = '00' if signature[:2] != '00' else '01'
        window.ui.txt_sign.setText(replacement + signature[2:])
        window.ui.btn_verify.click()
        assert dialogs[-1] == 'Verified Fail'
        if algorithm == 'rsa':
            message = 'Nguyen Trong Minh Hong Phuoc'
            window.ui.txt_plain_text.setText(message)
            window.ui.btn_encrypt.click()
            assert len(bytes.fromhex(window.ui.txt_cipher_text.toPlainText())) == 128
            window.ui.txt_plain_text.clear()
            window.ui.btn_decrypt.click()
            assert window.ui.txt_plain_text.toPlainText() == message
        window.close()

    window = import_module('signatures').MyApp()
    for algorithm in ['rsa', 'ecc']:
        getattr(window.ui, algorithm + '_btn_gen_keys').click()
        assert dialogs[-1] == 'Keys generated successfully'
        information = getattr(window.ui, algorithm + '_txt_info')
        information.setText('HUTECH University')
        getattr(window.ui, algorithm + '_btn_sign').click()
        assert bytes.fromhex(getattr(window.ui, algorithm + '_txt_sign').toPlainText())
        getattr(window.ui, algorithm + '_btn_verify').click()
        assert dialogs[-1] == 'Verified Successfully'
        information.setText('changed')
        getattr(window.ui, algorithm + '_btn_verify').click()
        assert dialogs[-1] == 'Verified Fail'
        information.setText('HUTECH University')
    window.ui.rsa_btn_verify.click()
    assert dialogs[-1] == 'Verified Successfully'
    window.close()
    print('Passed: RSA encryption/decryption; RSA/ECC signing, verification and tampering; combined exercise.')


def main():
    lab = Path(__file__).resolve().parent
    check_pdf_sources(lab)
    sys.path.insert(0, str(lab))
    qt = QApplication.instance() or QApplication([])
    original_cwd = Path.cwd()
    raw_get, raw_post = requests.get, requests.post
    with TemporaryDirectory() as directory, TemporaryFile(mode='w+') as log:
        try:
            # Relative key paths are deliberately retained from the PDF.
            os.chdir(directory)
            api = import_module('api')
            server = make_server('127.0.0.1', 0, api.app)
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            process = None
            try:
                command = (
                    "from werkzeug.serving import make_server; import api; "
                    "s = make_server('127.0.0.1', 0, api.app); "
                    "print(s.server_port, flush=True); s.serve_forever()"
                )
                process = subprocess.Popen(
                    [sys.executable, '-u', '-c', command],
                    cwd=lab.parents[1] / 'Bai2/lab-02',
                    stdout=subprocess.PIPE, stderr=log, text=True,
                    env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'},
                )
                port = process.stdout.readline().strip()
                if not port.isdigit():
                    log.seek(0)
                    raise RuntimeError(log.read())

                def route(url):
                    algorithm = url.split('/api/')[1].split('/')[0]
                    target_port = server.server_port if algorithm in ['rsa', 'ecc'] else port
                    return url.replace('127.0.0.1:5000', f'127.0.0.1:{target_port}')

                def get(url):
                    return raw_get(route(url), timeout=15)

                def post(url, json):
                    return raw_post(route(url), json=json, timeout=15)

                dialogs = []

                def dialog(message_box):
                    dialogs.append(message_box.text())
                    return QMessageBox.Ok

                with patch('requests.get', get), patch('requests.post', post), patch.object(QMessageBox, 'exec_', dialog):
                    check_classical(dialogs)
                    check_signatures(dialogs)

                window = import_module('caesar_cipher').MyApp()
                output = StringIO()
                with patch('requests.post', side_effect=requests.ConnectionError('offline')), redirect_stdout(output):
                    window.call_api_encrypt()
                assert 'Error: offline' in output.getvalue()
                window.close()
                qt.processEvents()
                print('Passed: Python 3 connection-error handling. Test keys were temporary.')
            finally:
                if process is not None:
                    process.terminate()
                    process.communicate(timeout=10)
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)
        finally:
            os.chdir(original_cwd)


if __name__ == '__main__':
    main()
