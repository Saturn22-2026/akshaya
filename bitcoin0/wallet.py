"""A key and the pay-to-pubkey-hash scripts the early client paid to."""

from __future__ import annotations

from .crypto import base58check, ecdsa_sign, hash160, new_secret, privkey_to_pubkey
from .script import p2pkh_script, push_data
from .tx import SIGHASH_ALL, Transaction, signature_hash


class Key:
    def __init__(self, secret: int):
        self.secret = secret
        self.pubkey = privkey_to_pubkey(secret)
        self.pubkey_hash = hash160(self.pubkey)

    @classmethod
    def generate(cls) -> "Key":
        return cls(new_secret())

    def p2pkh_script(self) -> bytes:
        return p2pkh_script(self.pubkey_hash)

    def address(self) -> str:
        return base58check(b"\x00" + self.pubkey_hash)

    def sign(self, tx: Transaction, input_index: int, prev_script: bytes) -> None:
        digest = signature_hash(tx, input_index, prev_script, SIGHASH_ALL)
        signature = ecdsa_sign(self.secret, digest) + bytes([SIGHASH_ALL])
        tx.inputs[input_index].script_sig = push_data(signature) + push_data(self.pubkey)
