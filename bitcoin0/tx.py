"""Transactions and the original (pre-segwit) signature hash."""

from __future__ import annotations

import struct

from .crypto import encode_varint, read_varint, sha256d

SIGHASH_ALL = 1
SIGHASH_NONE = 2
SIGHASH_SINGLE = 3
SIGHASH_ANYONECANPAY = 0x80
COIN = 100_000_000
MAX_MONEY = 21_000_000 * COIN

# uint256(1), returned by the original SignatureHash on an invalid index.
_HASH_ONE = (1).to_bytes(32, "little")


class TxIn:
    def __init__(self, prev_hash: bytes, prev_index: int, script_sig: bytes = b"", sequence: int = 0xFFFFFFFF):
        if len(prev_hash) != 32:
            raise ValueError("prev hash must be 32 bytes")
        self.prev_hash = prev_hash
        self.prev_index = prev_index
        self.script_sig = script_sig
        self.sequence = sequence

    def serialize(self) -> bytes:
        return (
            self.prev_hash
            + struct.pack("<I", self.prev_index)
            + encode_varint(len(self.script_sig))
            + self.script_sig
            + struct.pack("<I", self.sequence)
        )

    @property
    def is_coinbase(self) -> bool:
        return self.prev_hash == b"\x00" * 32 and self.prev_index == 0xFFFFFFFF


class TxOut:
    def __init__(self, value: int, script_pubkey: bytes):
        self.value = value
        self.script_pubkey = script_pubkey

    def serialize(self) -> bytes:
        return struct.pack("<q", self.value) + encode_varint(len(self.script_pubkey)) + self.script_pubkey


class Transaction:
    def __init__(self, inputs: list[TxIn], outputs: list[TxOut], version: int = 1, locktime: int = 0):
        self.version = version
        self.inputs = inputs
        self.outputs = outputs
        self.locktime = locktime

    def serialize(self) -> bytes:
        return (
            struct.pack("<i", self.version)
            + encode_varint(len(self.inputs))
            + b"".join(inp.serialize() for inp in self.inputs)
            + encode_varint(len(self.outputs))
            + b"".join(out.serialize() for out in self.outputs)
            + struct.pack("<I", self.locktime)
        )

    def txid(self) -> bytes:
        return sha256d(self.serialize())

    @property
    def is_coinbase(self) -> bool:
        return len(self.inputs) == 1 and self.inputs[0].is_coinbase


def _script_without_codeseparators(script: bytes) -> bytes:
    out = bytearray()
    i = 0
    while i < len(script):
        op = script[i]
        i += 1
        if op == 0xAB:  # OP_CODESEPARATOR
            continue
        if op < 76:
            size = op
        elif op == 76:
            size = script[i]
            i += 1
        elif op == 77:
            size = int.from_bytes(script[i : i + 2], "little")
            i += 2
        elif op == 78:
            size = int.from_bytes(script[i : i + 4], "little")
            i += 4
        else:
            out.append(op)
            continue
        out.append(op)
        if op >= 76:
            if op == 76:
                out.append(size)
            elif op == 77:
                out += size.to_bytes(2, "little")
            else:
                out += size.to_bytes(4, "little")
        out += script[i : i + size]
        i += size
    return bytes(out)


def signature_hash(tx: Transaction, input_index: int, script_code: bytes, hash_type: int) -> bytes:
    """
    Original SignatureHash from script.cpp, before BIP143.

    script_code is the previous output's scriptPubKey, with the signature
    already removed by the interpreter.
    """
    if input_index >= len(tx.inputs):
        return _HASH_ONE

    script_code = _script_without_codeseparators(script_code)
    base_type = hash_type & 0x1F
    inputs = [
        TxIn(inp.prev_hash, inp.prev_index, b"", inp.sequence) for inp in tx.inputs
    ]
    inputs[input_index].script_sig = script_code
    outputs = [TxOut(out.value, out.script_pubkey) for out in tx.outputs]

    if base_type == SIGHASH_NONE:
        outputs = []
        for i, inp in enumerate(inputs):
            if i != input_index:
                inp.sequence = 0
    elif base_type == SIGHASH_SINGLE:
        if input_index >= len(outputs):
            return _HASH_ONE
        outputs = outputs[: input_index + 1]
        for i in range(input_index):
            outputs[i] = TxOut(-1, b"")
        for i, inp in enumerate(inputs):
            if i != input_index:
                inp.sequence = 0
    elif base_type != SIGHASH_ALL:
        raise ValueError(f"unknown sighash type {hash_type}")

    if hash_type & SIGHASH_ANYONECANPAY:
        inputs = [inputs[input_index]]

    temp = Transaction(inputs, outputs, tx.version, tx.locktime)
    return sha256d(temp.serialize() + struct.pack("<I", hash_type))


def coinbase_transaction(height_script: bytes, reward: int, pay_script: bytes) -> Transaction:
    if not 2 <= len(height_script) <= 100:
        raise ValueError("coinbase script must be 2 to 100 bytes")
    return Transaction(
        [TxIn(b"\x00" * 32, 0xFFFFFFFF, height_script)],
        [TxOut(reward, pay_script)],
    )


def parse_transaction(buf: bytes, offset: int = 0) -> tuple[Transaction, int]:
    version = struct.unpack_from("<i", buf, offset)[0]
    offset += 4
    in_count, offset = read_varint(buf, offset)
    inputs = []
    for _ in range(in_count):
        prev = buf[offset : offset + 32]
        offset += 32
        index = struct.unpack_from("<I", buf, offset)[0]
        offset += 4
        script_len, offset = read_varint(buf, offset)
        script = buf[offset : offset + script_len]
        offset += script_len
        sequence = struct.unpack_from("<I", buf, offset)[0]
        offset += 4
        inputs.append(TxIn(prev, index, script, sequence))
    out_count, offset = read_varint(buf, offset)
    outputs = []
    for _ in range(out_count):
        value = struct.unpack_from("<q", buf, offset)[0]
        offset += 8
        script_len, offset = read_varint(buf, offset)
        script = buf[offset : offset + script_len]
        offset += script_len
        outputs.append(TxOut(value, script))
    locktime = struct.unpack_from("<I", buf, offset)[0]
    offset += 4
    return Transaction(inputs, outputs, version, locktime), offset
