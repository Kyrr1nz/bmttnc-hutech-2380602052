@echo off
setlocal
cd /d "%~dp0"
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -keyout server-key.key -out server-cert.crt -config server-cert.cnf
if errorlevel 1 echo Certificate generation failed. Check that OpenSSL is installed and on PATH.
endlocal
