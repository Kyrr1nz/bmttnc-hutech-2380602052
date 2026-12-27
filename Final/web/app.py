from datetime import timedelta
from functools import wraps
from hmac import compare_digest
from collections import defaultdict, deque
import secrets
import threading
import time
from flask import Flask, jsonify, request, session, redirect, url_for, render_template, g
from werkzeug.exceptions import HTTPException
from crypto.classical import CIPHERS, frequency, break_caesar
from .services import VaultError


def create_app(service, monitor=None, secret_key=None, secure=True):
    app = Flask(__name__)
    app.config.update(SECRET_KEY=secret_key or secrets.token_bytes(32), MAX_CONTENT_LENGTH=2 * 1024 * 1024,
                      SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SECURE=secure, SESSION_COOKIE_SAMESITE="Strict",
                      PERMANENT_SESSION_LIFETIME=timedelta(hours=1))
    app.extensions["vault"] = service
    login_attempts, limit_lock = defaultdict(deque), threading.Lock()

    def login_limit():
        now, ip = time.monotonic(), request.remote_addr or "unknown"
        with limit_lock:
            if ip not in login_attempts and len(login_attempts) >= 1024:
                oldest = min(login_attempts, key=lambda k: login_attempts[k][-1] if login_attempts[k] else 0)
                del login_attempts[oldest]
            attempts = login_attempts[ip]
            while attempts and now - attempts[0] > 60: attempts.popleft()
            if len(attempts) >= 10: raise VaultError("Quá nhiều yêu cầu đăng nhập; thử lại sau 60 giây.", 429)
            attempts.append(now)

    def body():
        obj = request.get_json()
        if not isinstance(obj, dict): raise VaultError("Body phải là JSON object.")
        return obj

    def bearer():
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "): raise VaultError("Cần Bearer token.", 401)
        return header[7:]

    def authenticated(function):
        @wraps(function)
        def wrapper(*args, **kwargs):
            g.user = service.authenticate(bearer())
            return function(*args, **kwargs)
        return wrapper

    def browser_user():
        try: return service.authenticate(session.get("token", ""))
        except VaultError: return None

    def csrf():
        token = session.setdefault("csrf", secrets.token_urlsafe(32))
        if request.method == "POST" and not compare_digest(request.form.get("csrf", ""), token):
            raise VaultError("CSRF token sai; tải lại trang.", 403)
        return token

    @app.after_request
    def headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self'; img-src 'self'; frame-ancestors 'none'; form-action 'self'"
        response.headers["Cache-Control"] = "no-store"
        if secure: response.headers["Strict-Transport-Security"] = "max-age=86400"
        return response

    @app.errorhandler(VaultError)
    def vault_error(error):
        if request.path.startswith("/api/"): return jsonify(error=str(error)), error.status
        return render_template("error.html", message=str(error)), error.status

    @app.errorhandler(ValueError)
    @app.errorhandler(KeyError)
    @app.errorhandler(TypeError)
    def invalid_input(_error):
        if request.path.startswith("/api/"): return jsonify(error="Dữ liệu không hợp lệ."), 400
        return render_template("error.html", message="Dữ liệu không hợp lệ."), 400

    @app.errorhandler(HTTPException)
    def http_error(error):
        if request.path.startswith("/api/"): return jsonify(error=error.description), error.code
        return render_template("error.html", message=error.description), error.code

    @app.get("/health")
    def health(): return {"status": "ok"}

    @app.post("/api/register")
    def register():
        login_limit()
        obj = body()
        return jsonify(service.register(obj.get("username"), obj.get("password"))), 201

    @app.post("/api/login")
    def login_api():
        login_limit()
        obj = body()
        return service.login(obj.get("username"), obj.get("password"))

    @app.post("/api/logout")
    @authenticated
    def logout_api():
        service.logout(bearer())
        return {"ok": True}

    @app.post("/api/keys")
    @authenticated
    def publish(): return service.publish_keys(g.user["username"], body())

    @app.get("/api/keys/<username>")
    @authenticated
    def public(username): return service.public_key(username)

    @app.get("/api/files")
    @authenticated
    def files(): return {"files": service.list_files(g.user["username"])}

    @app.get("/api/uploads")
    @authenticated
    def pending(): return {"uploads": service.pending_uploads(g.user["username"])}

    @app.delete("/api/uploads/<file_id>")
    @authenticated
    def cancel(file_id): return service.cancel_upload(g.user["username"], file_id)

    @app.post("/api/files")
    @authenticated
    def begin(): return jsonify(service.begin_upload(g.user["username"], body())), 201

    @app.put("/api/files/<file_id>/chunks/<int:index>")
    @authenticated
    def put(file_id, index): return service.put_chunk(g.user["username"], file_id, index, request.get_data())

    @app.post("/api/files/<file_id>/finish")
    @authenticated
    def finish(file_id): return service.finish_upload(g.user["username"], file_id)

    @app.get("/api/files/<file_id>")
    @authenticated
    def record(file_id): return service.get_record(g.user["username"], file_id)

    @app.get("/api/files/<file_id>/chunks/<int:index>")
    @authenticated
    def get(file_id, index):
        return app.response_class(service.get_chunk(g.user["username"], file_id, index), mimetype="application/octet-stream")

    @app.post("/api/files/<file_id>/shares")
    @authenticated
    def share(file_id): return service.share(g.user["username"], file_id, body())

    @app.post("/api/files/<file_id>/revoke")
    @authenticated
    def revoke(file_id): return service.revoke(g.user["username"], file_id, body())

    @app.get("/api/metrics")
    @authenticated
    def metrics():
        if not g.user["admin"]: raise VaultError("Cần quyền quản trị.", 403)
        return {"metrics": monitor.sample() if monitor else {}, "audit": service.store.events(),
                "audit_chain_valid": service.store.verify_audit()}

    @app.route("/login", methods=["GET", "POST"])
    def login_page():
        csrf_token, error = csrf(), None
        if request.method == "POST":
            try:
                login_limit()
                result = service.login(request.form.get("username", ""), request.form.get("password", ""))
                session.clear(); session["token"] = result["token"]; session.permanent = True
                return redirect(url_for("dashboard"))
            except VaultError as exc: error = str(exc)
        return render_template("login.html", csrf=csrf_token, error=error)

    @app.post("/logout")
    def logout_page():
        csrf()
        service.logout(session.get("token", "")); session.clear()
        return redirect(url_for("login_page"))

    @app.get("/")
    def dashboard():
        user = browser_user()
        if not user: return redirect(url_for("login_page"))
        return render_template("dashboard.html", user=user, csrf=csrf(), files=service.list_files(user["username"]),
                               metrics=monitor.sample() if monitor and user["admin"] else {},
                               events=service.store.events(50) if user["admin"] else [],
                               audit_valid=service.store.verify_audit() if user["admin"] else None)

    @app.route("/cipher-lab", methods=["GET", "POST"])
    def cipher_lab():
        token = csrf()
        text, key, algorithm, operation, result, error = "", "3", "Caesar", "encrypt", "", None
        if request.method == "POST":
            text, key = request.form.get("text", ""), request.form.get("key", "")
            algorithm, operation = request.form.get("algorithm", "Caesar"), request.form.get("operation", "encrypt")
            try:
                if len(text) > 10000 or len(key) > 100: raise ValueError("Giới hạn 10.000 ký tự, khóa 100 ký tự.")
                if algorithm not in CIPHERS or operation not in ("encrypt", "decrypt"): raise ValueError("Lựa chọn sai.")
                result = getattr(CIPHERS[algorithm](key), operation)(text)
            except ValueError as exc: error = str(exc)
        return render_template("cipher.html", csrf=token, text=text, key=key, algorithm=algorithm,
                               operation=operation, result=result, error=error, algorithms=CIPHERS,
                               frequency=frequency(text), candidates=break_caesar(text) if text else [])
    return app
