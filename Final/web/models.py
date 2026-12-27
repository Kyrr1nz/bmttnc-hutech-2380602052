from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
import json
import os
import sqlite3
import time
from crypto.keys import canonical

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
 username TEXT PRIMARY KEY, password TEXT NOT NULL, public TEXT,
 admin INTEGER NOT NULL DEFAULT 0, failed INTEGER NOT NULL DEFAULT 0,
 locked_until REAL NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS tokens (
 digest TEXT PRIMARY KEY, username TEXT NOT NULL REFERENCES users(username), expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS files (
 id TEXT PRIMARY KEY, owner TEXT NOT NULL REFERENCES users(username), record TEXT NOT NULL,
 ready INTEGER NOT NULL DEFAULT 0, acl_version INTEGER NOT NULL DEFAULT 0,
 bytes INTEGER NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS grants (
 file_id TEXT NOT NULL REFERENCES files(id), recipient TEXT NOT NULL REFERENCES users(username),
 envelope TEXT NOT NULL, PRIMARY KEY(file_id, recipient));
CREATE TABLE IF NOT EXISTS audit (
 id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, event TEXT NOT NULL,
 actor TEXT NOT NULL, detail TEXT NOT NULL, previous TEXT NOT NULL, digest TEXT NOT NULL);
"""


class Store:
    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.blobs = self.root / "blobs"
        self.blobs.mkdir(mode=0o700, exist_ok=True)
        self.path = self.root / "vault.sqlite3"
        with self.connect() as db:
            db.executescript(SCHEMA)
            db.execute("PRAGMA journal_mode=WAL")
        os.chmod(self.path, 0o600)

    @contextmanager
    def connect(self, write=False):
        db = sqlite3.connect(self.path, timeout=15)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        try:
            if write: db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally: db.close()

    def audit(self, db, event, actor, **detail):
        last = db.execute("SELECT digest FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        previous = last[0] if last else "0" * 64
        item = {"ts": time.time(), "event": event, "actor": actor, "detail": detail, "previous": previous}
        digest = sha256(canonical(item)).hexdigest()
        db.execute("INSERT INTO audit(ts,event,actor,detail,previous,digest) VALUES(?,?,?,?,?,?)",
                   (item["ts"], event, actor, json.dumps(detail), previous, digest))

    def events(self, limit=100):
        with self.connect() as db:
            return [dict(row) for row in db.execute("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,))]

    def verify_audit(self):
        previous = "0" * 64
        with self.connect() as db:
            for row in db.execute("SELECT * FROM audit ORDER BY id"):
                item = {"ts": row["ts"], "event": row["event"], "actor": row["actor"],
                        "detail": json.loads(row["detail"]), "previous": previous}
                if row["previous"] != previous or sha256(canonical(item)).hexdigest() != row["digest"]:
                    return False
                previous = row["digest"]
        return True
