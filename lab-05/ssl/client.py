"""TLS client that verifies the locally generated certificate."""

import socket
import ssl
from pathlib import Path

HOST, PORT = "127.0.0.1", 8443
CERT = Path(__file__).parent / "certificates" / "server-cert.crt"


def main() -> None:
    message = input("Message to send: ")
    context = ssl.create_default_context(cafile=str(CERT))
    with socket.create_connection((HOST, PORT)) as raw:
        with context.wrap_socket(raw, server_hostname="localhost") as conn:
            conn.sendall(message.encode("utf-8"))
            print(conn.recv(4096).decode("utf-8"))


if __name__ == "__main__":
    main()
