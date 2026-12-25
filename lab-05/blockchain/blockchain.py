"""Educational proof-of-work blockchain (not a production currency)."""

import hashlib
import json
from block import Block


class Blockchain:
    def __init__(self, difficulty: int = 2):
        if difficulty < 1:
            raise ValueError("difficulty must be at least 1")
        self.difficulty = difficulty
        self.pending_transactions: list[dict] = []
        self.chain = [Block(1, [], 1, "0" * 64)]

    @staticmethod
    def valid_proof(previous_proof: int, proof: int, difficulty: int) -> bool:
        digest = hashlib.sha256(f"{previous_proof}{proof}".encode()).hexdigest()
        return digest.startswith("0" * difficulty)

    def proof_of_work(self, previous_proof: int) -> int:
        proof = 1
        while not self.valid_proof(previous_proof, proof, self.difficulty):
            proof += 1
        return proof

    def add_transaction(self, sender: str, recipient: str, amount: float) -> int:
        if not sender.strip() or not recipient.strip() or amount <= 0:
            raise ValueError("sender, recipient and a positive amount are required")
        self.pending_transactions.append({"sender": sender, "recipient": recipient, "amount": amount})
        return self.chain[-1].index + 1

    def mine(self, miner: str = "Miner") -> Block:
        previous = self.chain[-1]
        proof = self.proof_of_work(previous.proof)
        transactions = self.pending_transactions + [{"sender": "Genesis", "recipient": miner, "amount": 1}]
        block = Block(previous.index + 1, transactions, proof, previous.compute_hash())
        self.chain.append(block)
        self.pending_transactions = []
        return block

    def is_valid(self) -> bool:
        for previous, current in zip(self.chain, self.chain[1:]):
            if current.previous_hash != previous.compute_hash():
                return False
            if not self.valid_proof(previous.proof, current.proof, self.difficulty):
                return False
        return True

    def to_json(self) -> str:
        return json.dumps([b.to_dict() | {"hash": b.compute_hash()} for b in self.chain], indent=2)
