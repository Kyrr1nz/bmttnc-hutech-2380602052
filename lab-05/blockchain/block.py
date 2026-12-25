"""A minimal hash-linked block."""

from dataclasses import dataclass, field
import hashlib
import json
import time


@dataclass
class Block:
    index: int
    transactions: list[dict]
    proof: int
    previous_hash: str
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {"index": self.index, "timestamp": self.timestamp,
                "transactions": self.transactions, "proof": self.proof,
                "previous_hash": self.previous_hash}

    def compute_hash(self) -> str:
        payload = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

