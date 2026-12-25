"""Run the Lab 5 blockchain example."""

from blockchain import Blockchain


def main() -> None:
    chain = Blockchain(difficulty=2)
    chain.add_transaction("Alice", "Bob", 10)
    chain.add_transaction("Bob", "Charlie", 5)
    chain.add_transaction("Charlie", "Alice", 3)
    chain.mine()
    for block in chain.chain:
        print(block.to_dict())
        print("Hash:", block.compute_hash())
    print("Is Blockchain Valid:", chain.is_valid())


if __name__ == "__main__":
    main()
