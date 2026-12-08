#!/usr/bin/env python3
"""Regenerate vectors.json (SPEC section 8) with eyeo.seal and fixed keys/nonces.

Run from anywhere: python3 tools/make_vectors.py
The keys here are published test keys. They protect nothing.
"""
import base64
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import eyeo  # noqa: E402


def b64(b):
    return base64.b64encode(b).decode("ascii")


def key(n):
    return bytes((n + i) % 256 for i in range(32))


def nonce(n):
    return bytes((n * 7 + i) % 256 for i in range(12))


CASES = [
    ("ascii string", "house", "s3cr3t-EXAMPLE"),
    ("non-ascii string", "house", "p\u00e4ssw\u00f6rd-\u65e5\u672c\u8a9e-\U0001F511"),
    ("empty string", "empty", ""),
    ("number", "nums", 42.5),
    ("object", "obj", {"user": "bob", "n": [1, 2, {"deep": None}], "ok": True}),
    ("string that starts with eyeo:", "house", "eyeo:is a tool"),
    ("boolean", "flags", False),
    ("null", "flags", None),
]


# Two-part keys (SPEC 9.3): (name, keyid, unlock string, n, p, value). r is always 8.
DERIVED = [
    ("ascii unlock string, default parameters", "ids", "correct horse EXAMPLE", 1 << 15, 1, "s3cr3t-EXAMPLE"),
    ("non-ascii unlock string, smallest n", "house", "pa\u00dfwort-\u65e5\u672c\u8a9e", 1 << 14, 1, {"n": 1}),
    ("one-character unlock string, key id with . _ -, p = 2", "a.b_c-d", "x", 1 << 14, 2, ""),
]


def salt(n):
    return bytes((n * 11 + i) % 256 for i in range(16))


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def craft(version=1, length=None, keyid=b"house", rest=bytes(40)):
    n = len(keyid) if length is None else length
    return "eyeo:" + b64u(bytes([version, n]) + keyid + rest)


def main():
    valid = []
    for i, (name, keyid, value) in enumerate(CASES, start=1):
        k, n = key(i), nonce(i)
        valid.append({"name": name, "key": b64(k), "keyid": keyid, "nonce": b64(n), "value": value,
                      "stored": eyeo.seal(k, keyid, value, nonce=n)})
    base = valid[0]
    good = base["stored"]
    raw = base64.urlsafe_b64decode(good[5:] + "=" * (-len(good[5:]) % 4))
    n = raw[1]
    body = raw[2 + n:]

    def forged(header):
        return "eyeo:" + b64u(header + body)

    invalid = [
        {"stored": "eyeo:hidden", "reason": "the literal masked token: recognised before any decoding"},
        {"stored": "eyeo:", "reason": "empty payload: too short for header, nonce and tag"},
        {"stored": "eyeo:ab*d", "reason": "payload is not base64url (character outside A-Za-z0-9-_)"},
        {"stored": good + "=", "reason": "base64 padding present; the payload is unpadded"},
        {"stored": "eyeo:" + good[5:] + "A" * ((1 - len(good[5:])) % 4 or 4),
         "reason": "payload length is 1 mod 4: not decodable as base64url"},
        {"stored": craft(version=2), "reason": "unknown version byte (0x02)"},
        {"stored": craft(version=0), "reason": "unknown version byte (0x00)"},
        {"stored": craft(length=0), "reason": "keyid_length is zero"},
        {"stored": craft(length=33, keyid=b"a" * 33), "reason": "keyid_length 33 is longer than 32"},
        {"stored": craft(length=60), "reason": "keyid_length is longer than the remaining bytes"},
        {"stored": craft(keyid=b"House"), "reason": "bad keyid character: upper case"},
        {"stored": craft(keyid=b"-house"), "reason": "bad keyid character: must not start with '-'"},
        {"stored": craft(rest=bytes(27)), "reason": "too short for header + nonce(12) + tag(16)"},
        {"stored": forged(bytes([1, 5]) + b"horse"), "key": base["key"], "needs_key": True,
         "reason": "tampered header: keyid bytes changed (same length), parses but the AAD no longer matches"},
        {"stored": forged(bytes([1, 4]) + b"hous"), "key": base["key"], "needs_key": True,
         "reason": "tampered header: keyid and keyid_length changed, parses but the AAD no longer matches"},
        {"stored": "eyeo:" + b64u(raw[:-1] + bytes([raw[-1] ^ 1])), "key": base["key"], "needs_key": True,
         "reason": "tampered tag: last byte flipped, authentication fails"},
    ]
    derived = []
    for i, (name, keyid, unlock, n_, p_, value) in enumerate(DERIVED, start=20):
        k, s, nn = key(i), salt(i), nonce(i)
        cipher_key, check = eyeo.derive(k, keyid, unlock, s, n_, 8, p_)
        derived.append({"name": name, "key": b64(k), "keyid": keyid, "unlock": unlock, "kdf": "scrypt",
                        "n": n_, "r": 8, "p": p_, "salt": b64(s), "cipher_key": b64(cipher_key),
                        "check": b64(check), "nonce": b64(nn), "value": value,
                        "stored": eyeo.seal(cipher_key, keyid, value, nonce=nn)})
    doc = {"note": "eyeo value format test vectors (SPEC section 8); regenerate with tools/make_vectors.py. "
                   "Keys are public test keys. An 'invalid' entry must be rejected by parsing unless it has "
                   "\"needs_key\": true: those parse fine and must fail to decrypt with the given key. "
                   "'derived' holds two-part keys (SPEC 9.3): 'key' is the key-file key, 'cipher_key' and "
                   "'check' are what scrypt gives for it and 'unlock'; 'stored' is sealed under 'cipher_key'.",
           "valid": valid, "invalid": invalid, "derived": derived}
    (ROOT / "vectors.json").write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"vectors.json: {len(valid)} valid, {len(invalid)} invalid, {len(derived)} derived")


if __name__ == "__main__":
    main()
