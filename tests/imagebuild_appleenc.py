"""Encrypt a disk image as hdiutil -encryption does ("encrcdsa", version 2)."""

import hashlib
import hmac
import struct

from engine.crypto import aes, des

ROUNDS = 1000


def keys(bits=128):
    return bytes(range(1, 1 + bits // 8)), bytes(range(100, 120))


def cbc(cipher, last, data):
    out = bytearray()
    for j in range(0, len(data), 16):
        last = cipher.encrypt_block(bytes(
            x ^ y for x, y in zip(data[j:j + 16], last)))
        out += last
    return bytes(out)


def key_record(password, got, rounds=ROUNDS, suffix=b"CKIE\0", wrap="3des"):
    salt, iv = b"s" * 20, b"ivivivIV"
    plain = got[0] + got[1] + suffix
    unit = 16 if wrap == "aes" else 8
    pad = unit - len(plain) % unit
    plain += bytes([pad]) * pad
    kek = hashlib.pbkdf2_hmac("sha1", password.encode("utf-8"), salt, rounds,
                              24)
    if wrap == "aes":           # as macOS 26 does
        blob = cbc(aes.AES(kek), iv + bytes(8), plain)
    else:
        blob = des.cbc_encrypt(kek, iv, plain)
    return struct.pack(">4I32sI32s5I", 103, 0, rounds, 20, salt, 8, iv, 192,
                       0x80000001 if wrap == "aes" else 17, 7, 6,
                       len(blob)) + blob


def content(data, got, block=512):
    """The chunks, the last one filled up."""
    cipher = aes.AES(got[0])
    out = bytearray()
    for i in range(0, len(data), block):
        chunk = data[i:i + block].ljust(block, b"\0")
        last = hmac.new(got[1], struct.pack(">I", i // block),
                        hashlib.sha1).digest()[:16]
        out += cbc(cipher, last, chunk)
    return bytes(out)


def header(size, password, got, block=512, offset=4096, kind=1, **more):
    record = key_record(password, got, **more)
    head = b"encrcdsa" + struct.pack(
        ">7I16sIQQI", 2, 16, 5, 0x80000001, 8 * len(got[0]), 91, 160,
        b"u" * 16, block, size, offset, 1)
    head += struct.pack(">IQQ", kind, 200, len(record))
    return (head.ljust(200, b"\0") + record).ljust(offset, b"\0")


def build(data, password="secret", bits=128, block=512, **more):
    got = keys(bits)
    return header(len(data), password, got, block, **more) \
        + content(data, got, block)
