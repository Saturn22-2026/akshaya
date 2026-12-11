"""Blocks, the merkle root, and Satoshi's genesis block."""

from __future__ import annotations

import struct

from .crypto import bits_to_target, encode_varint, hash_hex, read_varint, sha256d
from .tx import COIN, Transaction, TxIn, TxOut, parse_transaction

GENESIS_TIMESTAMP = b"The Times 03/Jan/2009 Chancellor on brink of second bailout for banks"
GENESIS_PUBKEY = bytes.fromhex(
    "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb6"
    "49f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f"
)
GENESIS_HASH = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
GENESIS_MERKLE = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
GENESIS_TIME = 1231006505
GENESIS_BITS = 0x1D00FFFF
GENESIS_NONCE = 2083236893


def merkle_root(txids: list[bytes]) -> bytes:
    if not txids:
        raise ValueError("merkle root of an empty list")
    level = list(txids)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [sha256d(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def genesis_coinbase_script() -> bytes:
    # Same pushes as the 2009 genesis transaction: the difficulty bits, 0x04, then the headline.
    message = GENESIS_TIMESTAMP
    return bytes([0x04, 0xFF, 0xFF, 0x00, 0x1D, 0x01, 0x04, len(message)]) + message


def satoshi_genesis_transaction() -> Transaction:
    pubkey_script = bytes([len(GENESIS_PUBKEY)]) + GENESIS_PUBKEY + bytes([0xAC])
    return Transaction(
        [TxIn(b"\x00" * 32, 0xFFFFFFFF, genesis_coinbase_script())],
        [TxOut(50 * COIN, pubkey_script)],
    )


class Block:
    def __init__(
        self,
        transactions: list[Transaction],
        prev_hash: bytes,
        timestamp: int,
        bits: int,
        nonce: int = 0,
        version: int = 1,
    ):
        self.version = version
        self.prev_hash = prev_hash
        self.timestamp = timestamp
        self.bits = bits
        self.nonce = nonce
        self.transactions = transactions

    def merkle(self) -> bytes:
        return merkle_root([tx.txid() for tx in self.transactions])

    def header(self) -> bytes:
        return struct.pack("<I", self.version) + self.prev_hash + self.merkle() + struct.pack(
            "<III", self.timestamp, self.bits, self.nonce
        )

    def hash(self) -> bytes:
        return sha256d(self.header())

    def hash_hex(self) -> str:
        return hash_hex(self.hash())

    def proof_valid(self) -> bool:
        target = bits_to_target(self.bits)
        return int.from_bytes(self.hash(), "little") <= target

    def serialize(self) -> bytes:
        return self.header() + encode_varint(len(self.transactions)) + b"".join(
            tx.serialize() for tx in self.transactions
        )


def satoshi_genesis_block() -> Block:
    return Block(
        [satoshi_genesis_transaction()],
        prev_hash=b"\x00" * 32,
        timestamp=GENESIS_TIME,
        bits=GENESIS_BITS,
        nonce=GENESIS_NONCE,
    )


def mine_nonce(block: Block, max_nonce: int = 0xFFFFFFFF) -> int:
    target = bits_to_target(block.bits)
    prefix = block.header()[:76]
    for nonce in range(max_nonce + 1):
        digest = sha256d(prefix + struct.pack("<I", nonce))
        if int.from_bytes(digest, "little") <= target:
            block.nonce = nonce
            return nonce
    raise RuntimeError("exhausted nonce space")


def parse_block(buf: bytes) -> Block:
    version, prev, merkle, timestamp, bits, nonce = struct.unpack_from("<I32s32sIII", buf, 0)
    offset = 80
    count, offset = read_varint(buf, offset)
    txs = []
    for _ in range(count):
        tx, offset = parse_transaction(buf, offset)
        txs.append(tx)
    block = Block(txs, prev, timestamp, bits, nonce, version)
    if block.merkle() != merkle:
        raise ValueError("merkle root does not match transactions")
    return block
