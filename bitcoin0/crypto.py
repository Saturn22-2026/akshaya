"""Hashes, base58check, compact targets, and secp256k1 as Bitcoin used them in 2009."""

from __future__ import annotations

import hashlib
import hmac
import secrets

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256d(data: bytes) -> bytes:
    """Bitcoin's Hash(): SHA256(SHA256(data)). Internal byte order."""
    return sha256(sha256(data))


def hash160(data: bytes) -> bytes:
    return hashlib.new("ripemd160", sha256(data)).digest()


def hash_hex(raw: bytes) -> str:
    """Display order is the reverse of the internal hash bytes."""
    return raw[::-1].hex()


def encode_varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def read_varint(buf: bytes, offset: int) -> tuple[int, int]:
    first = buf[offset]
    if first < 0xFD:
        return first, offset + 1
    if first == 0xFD:
        return int.from_bytes(buf[offset + 1 : offset + 3], "little"), offset + 3
    if first == 0xFE:
        return int.from_bytes(buf[offset + 1 : offset + 5], "little"), offset + 5
    return int.from_bytes(buf[offset + 1 : offset + 9], "little"), offset + 9


class Point:
    def __init__(self, x: int | None = None, y: int | None = None):
        self.x = x
        self.y = y

    @property
    def infinity(self) -> bool:
        return self.x is None


INFINITY = Point()
G = Point(GX, GY)


def _add(p: Point, q: Point) -> Point:
    if p.infinity:
        return q
    if q.infinity:
        return p
    if p.x == q.x:
        if (p.y + q.y) % P == 0:
            return INFINITY
        lam = (3 * p.x * p.x) * pow(2 * p.y, -1, P) % P
    else:
        lam = (q.y - p.y) * pow((q.x - p.x) % P, -1, P) % P
    x = (lam * lam - p.x - q.x) % P
    y = (lam * (p.x - x) - p.y) % P
    return Point(x, y)


def _mul(k: int, point: Point) -> Point:
    result = INFINITY
    addend = point
    while k:
        if k & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        k >>= 1
    return result


def on_curve(point: Point) -> bool:
    if point.infinity:
        return False
    return (point.y * point.y - (point.x ** 3 + 7)) % P == 0


def privkey_to_pubkey(secret: int, compressed: bool = False) -> bytes:
    if not 1 <= secret < N:
        raise ValueError("private key out of range")
    point = _mul(secret, G)
    if compressed:
        prefix = 2 + (point.y & 1)
        return bytes([prefix]) + point.x.to_bytes(32, "big")
    return b"\x04" + point.x.to_bytes(32, "big") + point.y.to_bytes(32, "big")


def parse_pubkey(data: bytes) -> Point:
    if len(data) == 33 and data[0] in (2, 3):
        x = int.from_bytes(data[1:], "big")
        y2 = (pow(x, 3, P) + 7) % P
        y = pow(y2, (P + 1) // 4, P)
        if (y & 1) != (data[0] & 1):
            y = P - y
        point = Point(x, y)
    elif len(data) == 65 and data[0] == 4:
        point = Point(int.from_bytes(data[1:33], "big"), int.from_bytes(data[33:], "big"))
    else:
        raise ValueError("unsupported public key")
    if not on_curve(point):
        raise ValueError("public key is not on the curve")
    return point


def _rfc6979_k(secret: int, z: int) -> int:
    x = secret.to_bytes(32, "big")
    h1 = z.to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < N:
            return candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def _der_int(value: int) -> bytes:
    blob = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
    if blob[0] & 0x80:
        blob = b"\x00" + blob
    return bytes([2, len(blob)]) + blob


def ecdsa_sign(secret: int, digest: bytes) -> bytes:
    """DER signature. Low-s, which the original OpenSSL verifier also accepted."""
    z = int.from_bytes(digest, "big")
    k = _rfc6979_k(secret, z)
    r = _mul(k, G).x % N
    s = (pow(k, -1, N) * (z + r * secret)) % N
    if s > N // 2:
        s = N - s
    body = _der_int(r) + _der_int(s)
    return bytes([0x30, len(body)]) + body


def ecdsa_verify(pubkey: bytes, digest: bytes, der: bytes) -> bool:
    try:
        r, s = parse_der_signature(der)
        point = parse_pubkey(pubkey)
    except (ValueError, IndexError):
        return False
    if not (1 <= r < N and 1 <= s < N):
        return False
    z = int.from_bytes(digest, "big")
    w = pow(s, -1, N)
    u1 = (z * w) % N
    u2 = (r * w) % N
    recovered = _add(_mul(u1, G), _mul(u2, point))
    return (not recovered.infinity) and recovered.x % N == r


def parse_der_signature(der: bytes) -> tuple[int, int]:
    if len(der) < 8 or der[0] != 0x30:
        raise ValueError("bad DER sequence")
    if der[1] != len(der) - 2:
        raise ValueError("bad DER length")
    if der[2] != 2:
        raise ValueError("bad r marker")
    rlen = der[3]
    r = int.from_bytes(der[4 : 4 + rlen], "big")
    pos = 4 + rlen
    if der[pos] != 2:
        raise ValueError("bad s marker")
    slen = der[pos + 1]
    s = int.from_bytes(der[pos + 2 : pos + 2 + slen], "big")
    if pos + 2 + slen != len(der):
        raise ValueError("trailing DER bytes")
    return r, s


def base58check_decode(text: str) -> bytes:
    value = 0
    for char in text:
        value = value * 58 + _B58.index(char)
    pad = 0
    for char in text:
        if char == "1":
            pad += 1
        else:
            break
    body = value.to_bytes((value.bit_length() + 7) // 8, "big") if value else b""
    raw = b"\x00" * pad + body
    payload, checksum = raw[:-4], raw[-4:]
    if sha256d(payload)[:4] != checksum:
        raise ValueError("bad base58 checksum")
    return payload


def base58check(payload: bytes) -> str:
    checksum = sha256d(payload)[:4]
    value = int.from_bytes(payload + checksum, "big")
    out = ""
    while value:
        value, rem = divmod(value, 58)
        out = _B58[rem] + out
    pad = 0
    for byte in payload:
        if byte == 0:
            pad += 1
        else:
            break
    return "1" * pad + (out or "")


def new_secret() -> int:
    while True:
        secret = int.from_bytes(secrets.token_bytes(32), "big")
        if 1 <= secret < N:
            return secret


def bits_to_target(bits: int) -> int:
    """Decode nBits the way CBigNum::SetCompact did."""
    size = bits >> 24
    word = bits & 0x007FFFFF
    if bits & 0x00800000:
        raise ValueError("negative target")
    if size <= 3:
        target = word >> (8 * (3 - size))
    else:
        target = word << (8 * (size - 3))
    if target <= 0 or target >= 1 << 256:
        raise ValueError("target out of range")
    return target


def target_to_bits(target: int) -> int:
    if target <= 0:
        raise ValueError("target must be positive")
    size = (target.bit_length() + 7) // 8
    if size <= 3:
        compact = target << (8 * (3 - size))
    else:
        compact = target >> (8 * (size - 3))
    if compact & 0x00800000:
        compact >>= 8
        size += 1
    return (size << 24) | compact


def block_work(bits: int) -> int:
    """Chain work contributed by a block: (~target / (target + 1)) + 1 over 256 bits."""
    target = bits_to_target(bits)
    not_target = target ^ ((1 << 256) - 1)
    return (not_target // (target + 1)) + 1
