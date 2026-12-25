"""Small TLS echo server for the Lab 5 client demonstration."""

import socket
import ssl
from pathlib import Path

HOST, PORT = "127.0.0.1", 8443
CERTS = Path(__file__).parent / "certificates"


def main() -> None:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(CERTS / "server-cert.crt", CERTS / "server-key.key")
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((HOST, PORT))
        listener.listen(5)
        print(f"TLS server listening at {HOST}:{PORT}")
        while True:
            raw, address = listener.accept()
            with context.wrap_socket(raw, server_side=True) as conn:
                message = conn.recv(4096).decode("utf-8")
                print(f"Received from {address}: {message}")
                conn.sendall(f"Server received: {message}".encode("utf-8"))


if __name__ == "__main__":
    main()
