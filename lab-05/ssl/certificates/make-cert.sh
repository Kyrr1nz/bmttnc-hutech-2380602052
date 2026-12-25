#!/bin/sh
set -eu
cd "$(dirname "$0")"
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout server-key.key -out server-cert.crt -config server-cert.cnf
