#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
eyeo -- keep individual sensitive values out of places where they get read by accident.

A hidden value is one string in an ordinary JSON document:

    eyeo:<base64url(version || keyid_length || keyid || nonce || ciphertext || tag)>

Everything else in the document stays plain data. Reading never shows a hidden value unless the
caller says `reveal`. The preferred way to USE a value is to hand it to a program (`exec`, the
library) or to filter it out of text (`mask`), not to print it.

This is hygiene, not access control: whoever can read the key file can decrypt. A key file may
carry a policy (SPEC section 9): `ack` asks for an explicit acknowledgement before a reveal,
`secret` makes the real key from the key file plus an unlock string that is stored nowhere.

The contract is SPEC.md. This file is both the importable library (`import eyeo`, SPEC
section 7) and the CLI (`eyeo ...` or `python3 eyeo.py ...`, section 6). It runs on Linux,
macOS and Windows; what differs between them is in SPEC section 10.
"""

import argparse
import base64
import contextlib
import errno
import hmac
import json
import os
import re
import stat as _stat
import subprocess
import sys
import tempfile
import threading
import time
import warnings
from datetime import date
from pathlib import Path

try:
    import fcntl
except ImportError:     # Windows has no fcntl: the store lock is taken with msvcrt there (SPEC 10)
    fcntl = None
try:
    import msvcrt
except ImportError:     # ... and POSIX has no msvcrt
    msvcrt = None

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
except ImportError:
    AESGCM = Scrypt = None  # reported lazily by _require_crypto(): shape verbs work without it

__version__ = "0.1.2"   # the one place the version is written; pyproject.toml reads it from here

PROG = "eyeo"
ALGOS = {"aes256gcm": {"key": 32, "nonce": 12, "tag": 16}}
CODES = {"internal": 1, "usage": 2, "not_found": 3, "crypto": 4, "blocked": 5}
FORMATS = ("json", "text", "yaml")
VALUES_MODES = ("masked", "raw", "reveal")
MATCH_MODES = ("exact", "substr")   # SPEC 6, mask
REQUIRES = ("ack", "secret")        # SPEC 9: the values of policy.reveal.require
SCRYPT_DEFAULT = {"n": 1 << 15, "r": 8, "p": 1}     # SPEC 9.3: written into every new 'secret' key file
SCRYPT_N = (1 << 14, 1 << 20)       # accepted range of n (a power of two); r is always 8
SCRYPT_P = (1, 16)                  # accepted range of p
ENV_ACK, ENV_UNLOCK, ENV_UNLOCK_FILE = "EYEO_ACK", "EYEO_UNLOCK", "EYEO_UNLOCK_FILE"   # SPEC 9.5

# What differs by platform (SPEC 10). Module-level so that tests can exercise the other platform's path.
_WINDOWS = os.name == "nt"
PATHSEP = os.pathsep        # between the entries of $EYEO_PATH, $EYEO_KEY_PATH, $EYEO_UNLOCK_FILE: ':' or, on Windows, ';'
_LOCKING = "flock" if fcntl is not None else "msvcrt" if msvcrt is not None else None
_LOCK_POLL = 0.05           # Windows: seconds between two tries for a lock somebody else holds
_REPLACE_TRIES, _REPLACE_WAIT = 40, 0.05    # Windows: how long a rename or replace waits for a file somebody has open

MASKED = "eyeo:hidden"      # SPEC 2.2
PREFIX = "eyeo:"            # R1: anything starting with this is an eyeo value ...
ESCAPE = "eyeo::"           # ... except the escape marker, SPEC 2.1

KEYID_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,31}")
B64URL_RE = re.compile(r"[A-Za-z0-9_-]*")
ENVVAR_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
PLAIN_KEY_RE = re.compile(r"[^.\[\]\"\\]+")


class EyeoError(Exception):
    """Every failure the library reports. .code is the name, .exit the CLI exit code."""

    def __init__(self, code, message):
        if code not in CODES:
            raise ValueError(f"unknown error code {code!r}")
        super().__init__(message)
        self.code = code
        self.exit = CODES[code]
        self.message = message


def fail(code, message):
    raise EyeoError(code, message)


def warn(message):
    print(f"{PROG}: warning: {message}", file=sys.stderr)


class AccessNotCheckedWarning(UserWarning):
    """Issued on Windows where eyeo on POSIX would set or check the mode of a key file, an unlock
    file or a file written by `reveal --out`: there it cannot, and says so instead of staying
    silent (SPEC 10.6)."""


_ACCESS_NOTICE = ("on Windows eyeo does not set or check who can read key files, unlock files and files "
                  "written by reveal --out, so other accounts may be able to read them: check the access "
                  "control list (ACL) of these files and of the folders they are in")


def _access_not_checked():
    """Windows: the notice of SPEC 10.6. One fixed text from one place, so that Python's default
    warning filter shows it once per process however many files are met."""
    warnings.warn(_ACCESS_NOTICE, AccessNotCheckedWarning, stacklevel=1)


def typename(v):
    if isinstance(v, str):
        return "string"
    if isinstance(v, bool):
        return "boolean"
    if isinstance(v, (int, float)):
        return "number"
    if v is None:
        return "null"
    return "object" if isinstance(v, dict) else "array"


# ------------------------------------------------------------ value format ----

def _is_hidden(v):
    """R1: a string starting with 'eyeo:' is an eyeo value, except the escape 'eyeo::'."""
    return isinstance(v, str) and v.startswith(PREFIX) and not v.startswith(ESCAPE)


def _plain_form(v):
    """Plain data -> stored form: strings starting with 'eyeo:' get the escape (SPEC 2.1)."""
    if isinstance(v, dict):
        return {k: _plain_form(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_plain_form(x) for x in v]
    if isinstance(v, str) and v.startswith(PREFIX):
        return ESCAPE + v
    return v


def _unescape(s):
    return s[len(ESCAPE):] if s.startswith(ESCAPE) else s


def _contains_hidden(node):
    if isinstance(node, dict):
        return any(_contains_hidden(v) for v in node.values())
    if isinstance(node, list):
        return any(_contains_hidden(v) for v in node)
    return _is_hidden(node)


MAX_DEPTH = 100  # containers nested deeper than this are refused, on input and on read


def _check_json(v, _active=None, _depth=0):
    """Refuse anything that is not plain JSON data: a store must stay a document every JSON
    reader accepts. No NaN/Infinity, no non-string keys, no foreign objects (no silent coercion),
    no container that contains itself, nothing nested deeper than MAX_DEPTH. A container that is
    merely referenced twice (shared, not cyclic) is fine."""
    if isinstance(v, (dict, list)):
        if _active is None:
            _active = set()
        if id(v) in _active:
            fail("usage", "value is not JSON data: it contains itself (cyclic)")
        if _depth >= MAX_DEPTH:
            fail("usage", f"value is not JSON data: nested deeper than {MAX_DEPTH} levels")
        _active.add(id(v))
        if isinstance(v, dict):
            for k, x in v.items():
                if not isinstance(k, str):
                    fail("usage", "value is not JSON data: object keys must be strings")
                _check_json(x, _active, _depth + 1)
        else:
            for x in v:
                _check_json(x, _active, _depth + 1)
        _active.discard(id(v))
    elif isinstance(v, float):
        if v != v or v in (float("inf"), float("-inf")):
            fail("usage", "value is not JSON data: NaN and Infinity are not allowed")
    elif not (v is None or isinstance(v, (str, bool, int))):
        fail("usage", f"value is not JSON data: unsupported type {type(v).__name__}")


def _reject_masked(v):
    """SPEC 2.2: masked output fed back into a store is refused."""
    if isinstance(v, dict):
        for x in v.values():
            _reject_masked(x)
    elif isinstance(v, list):
        for x in v:
            _reject_masked(x)
    elif v == MASKED:
        fail("usage", f"refusing the masked token {MASKED!r} as a value (masked output was fed back in)")


_NONCE, _TAG, _VERSION = 12, 16, 1


def _decode_payload(stored):
    """Payload of an eyeo value -> raw bytes, or None if it is not canonical base64url."""
    payload = stored[len(PREFIX):]
    if not B64URL_RE.fullmatch(payload) or len(payload) % 4 == 1:
        return None
    try:
        raw = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
    except ValueError:
        return None
    return raw if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") == payload else None


def _header_keyid(stored):
    """The keyid named in a hidden value's header if it matches the keyid pattern, else None (R3).
    Lenient on purpose: used by `ls` for values this copy may not be able to read."""
    raw = _decode_payload(stored)
    if raw is None or len(raw) < 2 or raw[1] == 0 or len(raw) < 2 + raw[1]:
        return None
    try:
        keyid = raw[2:2 + raw[1]].decode("ascii")
    except UnicodeDecodeError:
        return None
    return keyid if KEYID_RE.fullmatch(keyid) else None


def parse(stored):
    """'eyeo:<payload>' -> (version, keyid, nonce, ciphertext_and_tag). EyeoError(crypto) if unreadable (R2)."""
    if stored == MASKED:  # exact comparison before any decoding (SPEC 2.2)
        fail("crypto", "this is the masked token, not a value")
    if not _is_hidden(stored):
        fail("crypto", "not an eyeo value")
    raw = _decode_payload(stored)
    if raw is None:
        fail("crypto", "unreadable eyeo value: payload is not base64url without padding")
    if len(raw) < 2:
        fail("crypto", "unreadable eyeo value: payload is too short")
    if raw[0] != _VERSION:
        fail("crypto", "unreadable eyeo value: format version is not known to this copy "
                       "(written by a newer eyeo? upgrade this copy)")
    n = raw[1]
    if not 1 <= n <= 32:
        fail("crypto", "unreadable eyeo value: key id length is not 1..32")
    if len(raw) < 2 + n + _NONCE + _TAG:
        fail("crypto", "unreadable eyeo value: payload is too short")
    try:
        keyid = raw[2:2 + n].decode("ascii")
    except UnicodeDecodeError:
        fail("crypto", "unreadable eyeo value: invalid key id")
    if not KEYID_RE.fullmatch(keyid):
        fail("crypto", "unreadable eyeo value: invalid key id")
    return raw[0], keyid, raw[2 + n:2 + n + _NONCE], raw[2 + n + _NONCE:]


def _aad(version, keyid):
    return PREFIX.encode("ascii") + bytes([version, len(keyid)]) + keyid.encode("ascii")


def _require_crypto():
    if AESGCM is None:
        fail("internal", "the 'cryptography' package is required but not importable")


def _check_key_bytes(key_bytes):
    if not isinstance(key_bytes, (bytes, bytearray)) or len(key_bytes) != ALGOS["aes256gcm"]["key"]:
        fail("usage", "key must be 32 bytes")


def _compact(value):
    try:
        return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError):
        fail("usage", "value is not representable as JSON")


def seal(key_bytes, keyid, value, nonce=None):
    """value -> stored string 'eyeo:<payload>' (SPEC 2). The cipher is aes256gcm, the only one there is."""
    _require_crypto()
    _check_key_bytes(key_bytes)
    if not isinstance(keyid, str) or not KEYID_RE.fullmatch(keyid):
        fail("usage", "invalid key id (want [a-z0-9][a-z0-9._-]{0,31})")
    if nonce is None:
        nonce = os.urandom(_NONCE)
    elif not isinstance(nonce, (bytes, bytearray)) or len(nonce) != _NONCE:
        fail("usage", "nonce must be 12 bytes")
    try:
        plaintext = _compact(value).encode("utf-8")
    except UnicodeEncodeError:
        fail("usage", "value is not valid UTF-8 text")
    ct = AESGCM(bytes(key_bytes)).encrypt(bytes(nonce), plaintext, _aad(_VERSION, keyid))
    raw = bytes([_VERSION, len(keyid)]) + keyid.encode("ascii") + bytes(nonce) + ct
    return PREFIX + base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _no_constant(name):
    raise ValueError("non-finite number")


def _loads(text):
    """Strict JSON: no NaN/Infinity literals, nothing nested deeper than MAX_DEPTH. Raises ValueError."""
    try:
        doc = json.loads(text, parse_constant=_no_constant)
    except RecursionError:
        raise ValueError("nested too deeply") from None
    _check_depth(doc)
    return doc


def _check_depth(doc):
    stack = [(doc, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, (dict, list)):
            if depth >= MAX_DEPTH:
                raise ValueError("nested too deeply")
            stack.extend((x, depth + 1) for x in (node.values() if isinstance(node, dict) else node))


def unseal(key_bytes, stored):
    """stored string -> the value inside. EyeoError(crypto) on any failure; never echoes content."""
    _require_crypto()
    _check_key_bytes(key_bytes)
    version, keyid, nonce, ct = parse(stored)
    try:
        plaintext = AESGCM(bytes(key_bytes)).decrypt(nonce, ct, _aad(version, keyid))
    except Exception as e:  # the library's message is not ours to forward: class name only
        fail("crypto", f"decryption failed (wrong key or corrupt value): {e.__class__.__name__}")
    try:
        return _loads(plaintext.decode("utf-8"))
    except ValueError:  # JSONDecodeError and UnicodeDecodeError are both ValueErrors
        fail("crypto", "decrypted payload is not valid JSON (corrupt value)")


def _at(where, fn, *a):
    """Run fn(*a); an EyeoError gets 'at <path>:' in front so a failure names its value."""
    try:
        return fn(*a)
    except EyeoError as e:
        raise EyeoError(e.code, f"at {where!r}: {e.message}") from None


# --------------------------------------------------------------------- keys ----

def config_dir():
    return Path.home() / ".config" / PROG


def _mode(path):
    """The permission bits of path, or None on Windows: the mode reported there is made up from
    the read-only flag and says nothing about who can read the file (SPEC 10)."""
    if _WINDOWS:
        return None
    return Path(path).stat().st_mode & 0o777


def _mode_text(path):
    mode = _mode(path)
    return None if mode is None else f"{mode:04o}"


def _chomp(text):
    """Drop ONE trailing line ending, '\n' or '\r\n' -- the same on every platform, so that a
    value piped in, or an unlock file, means the same string wherever it is read (SPEC 10)."""
    if text.endswith("\r\n"):
        return text[:-2]
    return text[:-1] if text.endswith("\n") else text


def _is_path(s):
    """SPEC 4: a STORE argument that contains a path separator is a path, anything else a bare
    name. Everywhere that is '/'; on Windows also '\\' and ':' (a drive letter -- and a bare name
    with a colon would leave the search directory or name an alternate data stream)."""
    return "/" in s or (_WINDOWS and ("\\" in s or ":" in s))


def _split_var(name):
    raw = os.environ[name]
    parts = raw.split(PATHSEP)
    if any(p == "" for p in parts):
        fail("usage", f"${name} has an empty entry (value {raw!r})")
    return [Path(p) for p in parts]


def search_dirs():
    """Directories searched for a bare store name: $EYEO_PATH, else ~/.config/eyeo."""
    if "EYEO_PATH" in os.environ:
        return _split_var("EYEO_PATH")
    return [config_dir()]


def key_dirs(store_real):
    if "EYEO_KEY_PATH" in os.environ:
        return _split_var("EYEO_KEY_PATH")
    return [config_dir() / "keys", Path(store_real).parent]


def find_key_file(keyid, store_real):
    """First DIR/<keyid>.key in the key search path, or None. (SPEC 3)"""
    for d in key_dirs(store_real):
        cand = d / f"{keyid}.key"
        if cand.is_file():
            return cand
    return None


_SALT, _CHECK = 16, 32
_SECRET_FIELDS = frozenset(("require", "kdf", "n", "r", "p", "salt", "check"))


class _Key:
    """One loaded key file: the key-file key and its validated policy rule (None = no policy)."""

    __slots__ = ("id", "path", "raw", "rule")

    def __init__(self, id, path, raw, rule):
        self.id, self.path, self.raw, self.rule = id, path, raw, rule

    @property
    def require(self):
        return self.rule["require"] if self.rule else None


def _b64_field(text, size):
    """Standard base64 of exactly `size` bytes -> the bytes, else None."""
    if not isinstance(text, str):
        return None
    try:
        raw = base64.b64decode(text, validate=True)
    except ValueError:
        return None
    return raw if len(raw) == size else None


def _scrypt_problem(n, r, p):
    """None if the scrypt parameters are ones this copy accepts (SPEC 9.3), else what is wrong."""
    for name, v in (("n", n), ("r", r), ("p", p)):
        if not isinstance(v, int) or isinstance(v, bool):
            return f"scrypt parameter {name} must be an integer"
    if not SCRYPT_N[0] <= n <= SCRYPT_N[1] or n & (n - 1):
        return f"scrypt parameter n must be a power of two from {SCRYPT_N[0]} to {SCRYPT_N[1]}"
    if r != 8:
        return "scrypt parameter r must be 8"
    if not SCRYPT_P[0] <= p <= SCRYPT_P[1]:
        return f"scrypt parameter p must be from {SCRYPT_P[0]} to {SCRYPT_P[1]}"
    return None


def _parse_policy(doc, path):
    """The key file's optional 'policy' object -> the validated 'reveal' rule, or None (SPEC 9.1).

    Anything this copy does not know -- a rule, a field, a value -- is an error, never ignored:
    a policy written by a newer eyeo must not be quietly weakened by an older one."""
    if "policy" not in doc:
        return None
    newer = "this copy does not know it and refuses to use the key (written by a newer eyeo? upgrade this copy)"
    policy = doc["policy"]
    if not isinstance(policy, dict):
        fail("crypto", f"key file {path}: field 'policy' must be an object")
    unknown = len(set(policy) - {"reveal"})
    if unknown:
        fail("crypto", f"key file {path}: policy has {unknown} unknown rule(s); {newer}")
    if "reveal" not in policy:
        return None
    rule = policy["reveal"]
    if not isinstance(rule, dict):
        fail("crypto", f"key file {path}: policy rule 'reveal' must be an object")
    require = rule.get("require")
    if not isinstance(require, str) or require not in REQUIRES:
        fail("crypto", f"key file {path}: policy reveal.require must be one of {', '.join(REQUIRES)}; {newer}")
    allowed = _SECRET_FIELDS if require == "secret" else frozenset(("require",))
    unknown = len(set(rule) - allowed)
    if unknown:
        fail("crypto", f"key file {path}: policy rule 'reveal' has {unknown} unknown field(s) for "
                       f"require = {require}; {newer}")
    if require == "ack":
        return {"require": "ack"}
    missing = sorted(allowed - set(rule))
    if missing:
        fail("crypto", f"key file {path}: policy rule 'reveal' lacks {', '.join(missing)}")
    if rule["kdf"] != "scrypt":
        fail("crypto", f"key file {path}: policy reveal.kdf must be scrypt; {newer}")
    problem = _scrypt_problem(rule["n"], rule["r"], rule["p"])
    if problem:
        fail("crypto", f"key file {path}: policy: {problem}")
    salt, check = _b64_field(rule["salt"], _SALT), _b64_field(rule["check"], _CHECK)
    if salt is None:
        fail("crypto", f"key file {path}: policy reveal.salt must be base64 of {_SALT} bytes")
    if check is None:
        fail("crypto", f"key file {path}: policy reveal.check must be base64 of {_CHECK} bytes")
    return {"require": "secret", "n": rule["n"], "r": rule["r"], "p": rule["p"], "salt": salt, "check": check}


def _load_key_file(path, keyid):
    """Key file -> _Key. Warns on stderr when group/others can read it; on Windows, where that
    cannot be told, the notice of SPEC 10.6 instead."""
    path = Path(path)
    try:
        doc = json.loads(path.read_bytes().decode("utf-8"))
    except (OSError, ValueError) as e:
        fail("crypto", f"key file {path} is unreadable or not valid JSON ({e.__class__.__name__})")
    if not isinstance(doc, dict):
        fail("crypto", f"key file {path} must contain a JSON object")
    if doc.get("id") != path.stem or path.stem != keyid:
        fail("crypto", f"key file {path}: field 'id' must equal the file name stem {path.stem!r}")
    if doc.get("algo") not in ALGOS:
        fail("crypto", f"key file {path}: field 'algo' must be one of {', '.join(ALGOS)}")
    if not isinstance(doc.get("key"), str):
        fail("crypto", f"key file {path}: field 'key' is missing or not a string")
    try:
        raw = base64.b64decode(doc["key"], validate=True)
    except ValueError:
        fail("crypto", f"key file {path}: field 'key' is not valid base64")
    if len(raw) != ALGOS[doc["algo"]]["key"]:
        fail("crypto", f"key file {path}: key is {len(raw)} bytes, {doc['algo']} needs {ALGOS[doc['algo']]['key']}")
    rule = _parse_policy(doc, path)
    if _WINDOWS:
        _access_not_checked()
    else:
        mode = _mode(path)
        if mode & 0o077:
            warn(f"key file {path} is readable by group or others ({mode:04o}); expected 0600")
    return _Key(keyid, path, raw, rule)


def load_key(path, keyid):
    """Key file -> the 32 bytes of its 'key' field. Under a 'secret' policy that is only one of
    the two parts: the cipher key comes from derive() (SPEC 9.3)."""
    return _load_key_file(path, keyid).raw


def derive(key_bytes, keyid, unlock, salt, n, r, p):
    """The two-part key (SPEC 9.3): key-file key + unlock string -> (cipher key, check value),
    32 bytes each, from ONE scrypt run. The check value only verifies the unlock string."""
    _require_crypto()
    _check_key_bytes(key_bytes)
    if not isinstance(keyid, str) or not KEYID_RE.fullmatch(keyid):
        fail("usage", "invalid key id (want [a-z0-9][a-z0-9._-]{0,31})")
    if not isinstance(unlock, str) or unlock == "":
        fail("usage", "the unlock string must be a non-empty string")
    try:
        secret = unlock.encode("utf-8")
    except UnicodeEncodeError:
        fail("usage", "the unlock string is not valid UTF-8 text")
    if not isinstance(salt, (bytes, bytearray)) or len(salt) != _SALT:
        fail("usage", f"salt must be {_SALT} bytes")
    problem = _scrypt_problem(n, r, p)
    if problem:
        fail("usage", problem)
    try:
        out = Scrypt(salt=b"eyeo:secret:" + keyid.encode("ascii") + b":" + bytes(salt), length=32 + _CHECK,
                     n=n, r=r, p=p).derive(bytes(key_bytes) + secret)
    except Exception as e:  # e.g. not enough memory for these parameters; never forward the message
        fail("internal", f"scrypt failed ({e.__class__.__name__})")
    return out[:32], out[32:]


# -- acknowledgement and unlock string: where they may come from (SPEC 9.5) ----

def _ids(value, what="ack"):
    """None, one key id, or an iterable of key ids -> frozenset of key ids."""
    if value is None:
        return frozenset()
    if isinstance(value, str):
        value = (value,)
    try:
        out = frozenset(value)
    except TypeError:
        fail("usage", f"{what} must be a key id or a list of key ids")
    for k in out:
        if not isinstance(k, str) or not KEYID_RE.fullmatch(k):
            fail("usage", f"{what} must be a key id or a list of key ids (want [a-z0-9][a-z0-9._-]{{0,31}})")
    return out


def _env_ack():
    """The key ids named in $EYEO_ACK (comma-separated); an unset variable names none."""
    if ENV_ACK not in os.environ:
        return frozenset()
    parts = os.environ[ENV_ACK].split(",")
    if not all(KEYID_RE.fullmatch(p) for p in parts):
        fail("usage", f"${ENV_ACK} must be key ids separated by commas, nothing else")
    return frozenset(parts)


class _UnlockFile:
    """Marks an unlock source as a file to read (when, and only when, its key is used)."""

    __slots__ = ("path",)

    def __init__(self, path):
        self.path = path


def read_unlock_file(path):
    """An unlock string kept in a file: UTF-8, ONE trailing line ending dropped, must not be empty."""
    path = Path(path)
    try:
        data = path.read_bytes()
        mode = _mode(path)
    except OSError as e:
        fail("not_found", f"cannot read unlock file {path}: {e.strerror}")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        fail("usage", f"unlock file {path} is not valid UTF-8")
    text = _chomp(text)
    if text == "":
        fail("usage", f"unlock file {path} is empty")
    if _WINDOWS:
        _access_not_checked()
    elif mode & 0o077:
        warn(f"unlock file {path} is readable by group or others ({mode:04o}); expected 0600")
    return text


def _parse_unlock_files(entries, what):
    """['KEYID=FILE', ...] -> {keyid: _UnlockFile}. Entries are never echoed in an error."""
    out = {}
    for n, entry in enumerate(entries, start=1):
        keyid, sep, path = entry.partition("=")
        if not sep or not KEYID_RE.fullmatch(keyid) or path == "":
            fail("usage", f"{what}: entry {n} must be KEYID=FILE")
        if keyid in out:
            fail("usage", f"{what} names key {keyid!r} more than once")
        out[keyid] = _UnlockFile(path)
    return out


def _check_unlock(unlock):
    """The library argument unlock={keyid: string} -> a validated copy ({} for None)."""
    if unlock is None:
        return {}
    if not isinstance(unlock, dict):
        fail("usage", "unlock must be a dict {key id: unlock string}")
    for k, v in unlock.items():
        if not isinstance(k, str) or not KEYID_RE.fullmatch(k):
            fail("usage", "unlock must be a dict {key id: unlock string}: invalid key id")
        if not isinstance(v, _UnlockFile) and (not isinstance(v, str) or v == ""):
            fail("usage", "unlock must be a dict {key id: unlock string}: a string must be non-empty text")
    return dict(unlock)


def _how_to_unlock(keyid):
    return (f"in a file: --unlock-file {keyid}=FILE or ${ENV_UNLOCK_FILE}={keyid}=FILE; or in the environment: "
            f"${ENV_UNLOCK}='{keyid}=STRING' (library: unlock={{{keyid!r}: STRING}}); never as a command-line argument")


def _unlock_for(keyid, explicit, creating=False):
    """The unlock string for keyid from exactly one source (SPEC 9.5). Never echoes a source's content."""
    found = []
    if keyid in explicit:
        found.append(explicit[keyid])
    if ENV_UNLOCK in os.environ:
        name, sep, text = os.environ[ENV_UNLOCK].partition("=")
        if not sep or not KEYID_RE.fullmatch(name) or text == "":
            fail("usage", f"${ENV_UNLOCK} must be KEYID=STRING (its content is not shown)")
        if name == keyid:
            found.append(text)
    if ENV_UNLOCK_FILE in os.environ:
        files = _parse_unlock_files(os.environ[ENV_UNLOCK_FILE].split(PATHSEP), f"${ENV_UNLOCK_FILE}")
        if keyid in files:
            found.append(files[keyid])
    if len(found) > 1:
        fail("usage", f"more than one unlock source names key {keyid!r}; give exactly one "
                      f"(--unlock-file or the library argument, ${ENV_UNLOCK}, ${ENV_UNLOCK_FILE})")
    if not found and creating:
        fail("usage", f"a new key needs a choice, and none was made; nothing was written. One of: "
                      f"(1) give the unlock string that key {keyid!r} will need from now on -- {_how_to_unlock(keyid)}; "
                      f"(2) --require ack, for a key that only wants an acknowledgement before a reveal; "
                      f"(3) --unprotected, for a key that works with the key file alone")
    if not found:
        fail("not_found", f"key {keyid!r} needs an unlock string (its key file's policy says reveal.require = secret) "
                          f"and none was given for it. Give it {_how_to_unlock(keyid)}. If this key should work "
                          f"without one, make another with `eyeo keygen NEWID --unprotected` and move the values "
                          f"over with `eyeo rekey`")
    src = found[0]
    return read_unlock_file(src.path) if isinstance(src, _UnlockFile) else src


def _wrong_unlock(keyid):
    return (f"wrong unlock string for key {keyid!r}: it does not match the check value in the key file "
            f"(nothing was decrypted or written with it)")


class _Keys:
    """Keys loaded for one operation, by keyid. A two-part key is derived at most once here."""

    def __init__(self, store_real, unlock=None):
        self.store_real = store_real
        self.unlock = unlock if unlock is not None else {}
        self._files = {}
        self._cipher = {}
        self.mismatch = set()   # 'secret' keys whose unlock string does not match the key file's check value

    def file(self, keyid):
        if keyid not in self._files:
            path = find_key_file(keyid, self.store_real)
            if path is None:
                searched = ", ".join(str(d) for d in key_dirs(self.store_real))
                fail("not_found", f"key {keyid!r} not found (searched: {searched})")
            self._files[keyid] = _load_key_file(path, keyid)
        return self._files[keyid]

    def cipher(self, keyid, writing=False):
        """The key that encrypts and decrypts values naming keyid. writing=True refuses an unlock
        string that fails the check value, so nothing is ever hidden under a mistyped one.
        Decryption is not gated on the check value: unseal() below tries, and names the cause."""
        if keyid not in self._cipher:
            k = self.file(keyid)
            if k.require == "secret":
                rule = k.rule
                key, check = derive(k.raw, keyid, _unlock_for(keyid, self.unlock), rule["salt"],
                                    rule["n"], rule["r"], rule["p"])
                if not hmac.compare_digest(check, rule["check"]):
                    self.mismatch.add(keyid)
                self._cipher[keyid] = key
            else:
                self._cipher[keyid] = k.raw
        if writing and keyid in self.mismatch:
            fail("crypto", _wrong_unlock(keyid))
        return self._cipher[keyid]

    def acknowledge(self, keyid, acks, what="hand plaintext to the caller"):
        """SPEC 9.2: plaintext under a key whose policy says 'ack' goes to the caller only when
        the caller names that key: in `acks` (CLI --ack, library ack=) or in $EYEO_ACK."""
        self.acknowledge_key(self.file(keyid), acks, what)

    @staticmethod
    def acknowledge_key(k, acks, what="hand plaintext to the caller"):
        keyid = k.id
        if k.require != "ack" or keyid in acks or keyid in _env_ack():
            return
        fail("blocked", f"key {keyid!r} is guarded (its key file's policy says reveal.require = {k.require}): this "
                        f"would {what}, and that needs an acknowledgement that names the key. "
                        f"To allow it: --ack {keyid}, or {keyid} in ${ENV_ACK} (key ids separated by commas), or "
                        f"ack={keyid!r} in the library. An agent does not acknowledge on its own initiative: "
                        f"ask whoever owns the store")

    def unseal(self, stored, acks=None):
        """Decrypt one stored value. acks=None: the plaintext stays inside eyeo or goes to a filter
        (mask, doctor); a set of key ids (possibly empty): it goes to the caller, so the key's
        policy is asked first."""
        keyid = parse(stored)[1]
        if acks is not None:
            self.acknowledge(keyid, acks)
        key = self.cipher(keyid)
        try:
            return unseal(key, stored)
        except EyeoError:
            if keyid in self.mismatch:
                fail("crypto", _wrong_unlock(keyid))
            raise


def _windows_retry(call, sleep=time.sleep):
    """Windows only: call(), and again for about two seconds while it fails with PermissionError.

    Windows refuses to rename or replace a file while another program holds it open -- a reader
    caught in the middle of its read, a virus scanner or an indexer looking at a file that has
    just been written. That is normally over in milliseconds. After the last try the error is
    raised and reported like any other failed write; nothing has been changed by the failed tries."""
    for left in range(_REPLACE_TRIES - 1, -1, -1):
        try:
            return call()
        except PermissionError:
            if not left:
                raise
        sleep(_REPLACE_WAIT)


def _publish_new(tmp, path):
    """Give the finished file tmp the name path, in one step and ONLY if that name is free;
    FileExistsError if it is taken. POSIX: link() -- rename() would replace. Windows: rename(),
    which there refuses an existing name and, unlike a hard link, works on every filesystem.
    Where the platform's call is not available (a POSIX filesystem without hard links), this
    raises: there is no weaker way that is tried instead."""
    if _WINDOWS:
        _windows_retry(lambda: os.rename(tmp, path))
    else:
        os.link(tmp, path)


def _create_private(path, data):
    """Create path with data, 0600, NEVER replacing an existing file. False if the name exists.

    The complete file is written under a temporary name and published with _publish_new(), which
    fails if the name is taken: racing creators cannot overwrite each other, readers never see half
    a file. (0600 is a POSIX mode; on Windows the directory's ACL decides, SPEC 10.)
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".eyeo-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        try:
            _publish_new(tmp, path)
        except FileExistsError:
            return False
        return True
    except OSError as e:
        fail("blocked", f"cannot create {path}: {e.strerror}")
    finally:
        with contextlib.suppress(OSError):
            os.unlink(tmp)


def keygen(keyid, dir=None, require="secret", unlock=None, kdf=None):
    """Write <dir>/<keyid>.key (default ~/.config/eyeo/keys), never overwriting. Returns the path.

    require="secret" (the default, SPEC 9): the key needs an unlock string from now on, and that
    string must be available NOW (unlock={keyid: string}, or the environment, SPEC 9.5).
    require="ack": acknowledgement before a reveal. require=None: no policy, the key file alone
    decrypts -- a deliberate choice, never a default. kdf={"n":..,"p":..} overrides scrypt parameters."""
    if not isinstance(keyid, str) or not KEYID_RE.fullmatch(keyid):
        fail("usage", "invalid key id (want [a-z0-9][a-z0-9._-]{0,31})")
    if require is not None and (not isinstance(require, str) or require not in REQUIRES):
        fail("usage", f"require must be one of {', '.join(REQUIRES)} (or, for no policy, the explicit opt-out)")
    if kdf is not None and require != "secret":
        fail("usage", "kdf parameters only apply to require = secret")
    explicit = _check_unlock(unlock)
    target = (Path(dir) if dir is not None else config_dir() / "keys") / f"{keyid}.key"
    if os.path.lexists(target):
        fail("blocked", f"refusing to overwrite existing key file {target}")
    raw = os.urandom(32)
    doc = {"id": keyid, "algo": "aes256gcm", "key": base64.b64encode(raw).decode("ascii"),
           "created": date.today().isoformat()}
    if require == "ack":
        doc["policy"] = {"reveal": {"require": "ack"}}
    elif require == "secret":
        params = dict(SCRYPT_DEFAULT)
        if kdf is not None:
            if not isinstance(kdf, dict) or set(kdf) - set(params):
                fail("usage", "kdf must be a dict with keys from n, r, p")
            params.update(kdf)
        problem = _scrypt_problem(**params)
        if problem:
            fail("usage", problem)
        salt = os.urandom(_SALT)
        _, check = derive(raw, keyid, _unlock_for(keyid, explicit, creating=True), salt, **params)
        doc["policy"] = {"reveal": {"require": "secret", "kdf": "scrypt", **params,
                                    "salt": base64.b64encode(salt).decode("ascii"),
                                    "check": base64.b64encode(check).decode("ascii")}}
    if not _create_private(target, (json.dumps(doc, indent=2) + "\n").encode("utf-8")):
        fail("blocked", f"refusing to overwrite existing key file {target}")
    if _WINDOWS:    # the new file is not 0600 there: the folder's ACL decides (SPEC 10.6)
        _access_not_checked()
    return target


def _key_file_for(keyid, dir):
    """A key file addressed without a store: DIR, else $EYEO_KEY_PATH, else ~/.config/eyeo/keys."""
    if not isinstance(keyid, str) or not KEYID_RE.fullmatch(keyid):
        fail("usage", "invalid key id (want [a-z0-9][a-z0-9._-]{0,31})")
    if dir is not None:
        dirs = [Path(dir)]
    elif "EYEO_KEY_PATH" in os.environ:
        dirs = _split_var("EYEO_KEY_PATH")
    else:
        dirs = [config_dir() / "keys"]
    for d in dirs:
        cand = d / f"{keyid}.key"
        if cand.is_file():
            return cand
    fail("not_found", f"key {keyid!r} not found (searched: {', '.join(str(d) for d in dirs)})")


def key_policy(keyid, dir=None):
    """What the key file demands: {'keyid', 'file', 'require': None|'ack'|'secret'} plus the KDF
    name and parameters for 'secret'. No key material, no salt, no check value."""
    path = _key_file_for(keyid, dir)
    k = _load_key_file(path, keyid)
    out = {"keyid": keyid, "file": str(path), "require": k.require}
    if k.require == "secret":
        out.update(kdf="scrypt", n=k.rule["n"], r=k.rule["r"], p=k.rule["p"])
    return out


def _secret_needs_rekey(keyid):
    return (f"the cipher key of a 'secret' key is made from the key file AND the unlock string, so that policy "
            f"cannot be added, removed or given another string by editing key {keyid!r}: every value hidden under "
            f"it would stop decrypting. Nothing was changed. Do this instead: (1) `eyeo keygen NEWID` with the "
            f"policy you want; (2) `eyeo rekey STORE --from {keyid} --to NEWID` for EVERY store that uses "
            f"{keyid!r}; (3) `eyeo doctor STORE` on each; (4) only then delete the old key file")


def set_policy(keyid, require, dir=None, ack=None):
    """Set an existing key file's policy to 'ack' or to none (require=None). True if the file changed.

    Only these two are an edit of the key file, because the cipher key stays the same. Anything
    to or from 'secret' is refused with the steps to take (new key + rekey, SPEC 9.4). Taking an
    'ack' policy away needs the acknowledgement for that key."""
    if require == "secret":
        fail("blocked", _secret_needs_rekey(keyid))
    if require is not None and require != "ack":
        fail("usage", "require must be ack (or, for no policy, the explicit opt-out)")
    acks = _ids(ack)
    path = _key_file_for(keyid, dir)
    real = Path(os.path.realpath(path))
    with _store_lock(real):
        k = _load_key_file(path, keyid)
        if k.require == "secret":
            fail("blocked", _secret_needs_rekey(keyid))
        if k.require == require:
            return False
        if k.require == "ack":
            _Keys.acknowledge_key(k, acks, "take the guard off this key")
        doc = json.loads(path.read_bytes().decode("utf-8"))
        policy = doc.get("policy", {})
        if require is None:
            policy.pop("reveal", None)
        else:
            policy["reveal"] = {"require": require}
        if policy:
            doc["policy"] = policy
        else:
            doc.pop("policy", None)
        _write_store(real, doc)
        return True


# -------------------------------------------------------------------- paths ----

def parse_path(spec, allow_empty=False):
    """'a.b[2].c' / 'a."b.c"' / '[0].x' -> ['a', 'b', 2, 'c'] (ints index arrays)."""
    if spec == "":
        if allow_empty:
            return []
        fail("usage", "empty path")
    tokens, i, n = [], 0, len(spec)
    while i < n:
        c = spec[i]
        if c == "[":
            j = spec.find("]", i + 1)
            if j < 0:
                fail("usage", f"bad path syntax (unterminated '['): {spec!r}")
            inner = spec[i + 1:j]
            if not re.fullmatch(r"-?[0-9]+", inner):
                fail("usage", f"bad path index {inner!r} in {spec!r} (must be an integer)")
            tokens.append(int(inner))
            i = j + 1
            if i < n and spec[i] not in ".[":
                fail("usage", f"bad path syntax (text right after ']'): {spec!r}")
            continue
        if c == ".":
            i += 1
            if i == 1 or i >= n or spec[i] == ".":
                fail("usage", f"bad path syntax (empty segment): {spec!r}")
            if spec[i] == "[":
                continue
        parts, quoted = [], False
        while i < n and spec[i] not in ".[":
            if spec[i] == '"':
                i += 1
                buf = []
                while True:
                    if i >= n:
                        fail("usage", f"bad path syntax (unterminated quote): {spec!r}")
                    ch = spec[i]
                    if ch == "\\":
                        if i + 1 >= n or spec[i + 1] not in '"\\':
                            fail("usage", f"bad path syntax (only \\\" and \\\\ may follow a backslash): {spec!r}")
                        buf.append(spec[i + 1])
                        i += 2
                    elif ch == '"':
                        i += 1
                        break
                    else:
                        buf.append(ch)
                        i += 1
                parts.append("".join(buf))
                quoted = True
            else:
                parts.append(spec[i])
                i += 1
        if not parts and not quoted:
            fail("usage", f"bad path syntax: {spec!r}")
        tokens.append("".join(parts))
    return tokens


def fmt_path(tokens):
    """Tokens -> path text that parse_path reads back (keys with . [ ] " \\ or empty are quoted)."""
    out = ""
    for t in tokens:
        if isinstance(t, int):
            out += f"[{t}]"
        else:
            key = t if PLAIN_KEY_RE.fullmatch(t) else '"' + t.replace("\\", "\\\\").replace('"', '\\"') + '"'
            out += f".{key}" if out else key
    return out


def _writable(tokens):
    for t in tokens:
        if isinstance(t, int) and t < 0:
            fail("usage", "negative array indexes are allowed for reading only")


MISSING = object()  # "no such path", distinct from a JSON null that is present


def try_get(doc, tokens):
    node = doc
    for t in tokens:
        if isinstance(t, int):
            if not isinstance(node, list) or t < -len(node) or t >= len(node):
                return MISSING
        elif not isinstance(node, dict) or t not in node:
            return MISSING
        node = node[t]
    return node


def get_node(doc, tokens, where):
    node = try_get(doc, tokens)
    if node is MISSING:
        fail("not_found", f"path not found: {where!r}")
    return node


def set_node(doc, tokens, value):
    """Set, creating missing intermediate objects; an index equal to the length appends."""
    node = doc
    for depth, t in enumerate(tokens):
        last = depth == len(tokens) - 1
        nxt = None if last else tokens[depth + 1]
        if isinstance(t, int):
            if not isinstance(node, list):
                fail("not_found", f"cannot set: expected array, found {typename(node)}")
            if t > len(node):
                fail("not_found", f"cannot set: index {t} out of range (array has {len(node)} items)")
            if last:
                if t == len(node):
                    node.append(value)
                else:
                    node[t] = value
                return
            if t == len(node):
                node.append([] if isinstance(nxt, int) else {})
            elif not isinstance(node[t], (dict, list)):
                fail("not_found", f"cannot set: array index {t} holds a {typename(node[t])}, not a container")
            node = node[t]
        else:
            if not isinstance(node, dict):
                fail("not_found", f"cannot set: expected object, found {typename(node)}")
            if last:
                node[t] = value
                return
            if t not in node:
                node[t] = [] if isinstance(nxt, int) else {}
            elif not isinstance(node[t], (dict, list)):
                fail("not_found", f"cannot set: key {t!r} holds a {typename(node[t])}, not a container")
            node = node[t]


def del_node(doc, tokens):
    parent = get_node(doc, tokens[:-1], fmt_path(tokens[:-1]))
    last = tokens[-1]
    if isinstance(last, int):
        if not isinstance(parent, list) or last >= len(parent):
            fail("not_found", "nothing to delete (index out of range)")
        del parent[last]
    else:
        if not isinstance(parent, dict) or last not in parent:
            fail("not_found", f"nothing to delete (key {last!r} missing)")
        del parent[last]


def _map_strings(node, f, tokens=()):
    """Copy of node with every string leaf replaced by f(string, tokens); containers are rebuilt."""
    if isinstance(node, dict):
        return {k: _map_strings(v, f, tokens + (k,)) for k, v in node.items()}
    if isinstance(node, list):
        return [_map_strings(v, f, tokens + (i,)) for i, v in enumerate(node)]
    if isinstance(node, str):
        return f(node, list(tokens))
    return node


def _transform(node, f, tokens):
    """_map_strings that also accepts a bare scalar (a number is returned as it is)."""
    if isinstance(node, (dict, list)):
        return _map_strings(node, f, tuple(tokens))
    return f(node, list(tokens)) if isinstance(node, str) else node


def _walk_hidden(node, tokens, out):
    """Collect (tokens, stored) for every hidden value, document order."""
    if isinstance(node, dict):
        for k, v in node.items():
            _walk_hidden(v, tokens + [k], out)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            _walk_hidden(v, tokens + [i], out)
    elif _is_hidden(node):
        out.append((tokens, node))
    return out


# -------------------------------------------------------------------- store ----

def _lock_msvcrt(fd, sleep=time.sleep):
    """Windows: exclusive lock on the first byte of the lock file, waiting as long as it takes.

    msvcrt's own waiting call (LK_LOCK) gives up after ten seconds, so this asks without waiting
    (LK_NBLCK) and asks again until the holder lets go: the same unbounded wait as flock()."""
    while True:
        os.lseek(fd, 0, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            return
        except OSError as e:
            if e.errno not in (errno.EACCES, errno.EDEADLK):    # anything but "somebody else holds it"
                raise
        sleep(_LOCK_POLL)


def _unlock_msvcrt(fd):
    os.lseek(fd, 0, os.SEEK_SET)
    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)


@contextlib.contextmanager
def _store_lock(real):
    """Exclusive lock for one read-modify-write on the sibling file .<name>.lock.

    The store itself is replaced on every write (new inode), so it cannot carry the lock.
    flock() where there is fcntl, a byte-range lock through msvcrt on Windows (SPEC 10); a
    platform with neither gets an error, never an unlocked write.
    """
    lock = real.parent / f".{real.name}.lock"
    if _LOCKING is None:
        fail("blocked", f"cannot take the store lock {lock}: this platform has neither fcntl nor msvcrt")
    try:
        fd = os.open(str(lock), os.O_RDWR | os.O_CREAT, 0o600)
    except OSError as e:
        fail("blocked", f"cannot take the store lock {lock}: {e.strerror}")
    held = False
    try:
        if _LOCKING == "flock":
            fcntl.flock(fd, fcntl.LOCK_EX)
        else:
            try:
                _lock_msvcrt(fd)
            except OSError as e:
                fail("blocked", f"cannot take the store lock {lock}: {e.strerror}")
            held = True
        yield
    finally:
        if held:    # Windows: let go explicitly; the system would otherwise do it some time after the close
            with contextlib.suppress(OSError):
                _unlock_msvcrt(fd)
        os.close(fd)  # closing the descriptor releases a flock


def _replace(tmp, dst, sleep=time.sleep):
    """os.replace(tmp, dst): one call on POSIX, patient on Windows (_windows_retry). Either way dst
    is the old complete file until it is the new complete file."""
    if _WINDOWS:
        _windows_retry(lambda: os.replace(tmp, dst), sleep)
    else:
        os.replace(tmp, dst)


def _write_store(real, doc):
    """Atomic write: temp file beside the real file, fsync, os.replace. Keeps mode/uid/gid of an
    existing file (fails with 'blocked' if ownership cannot be kept); a new file is 0600.
    Mode and owner are POSIX: on Windows neither is set or kept, the directory's ACL decides (SPEC 10)."""
    try:
        _check_depth(doc)  # never write a document this copy would refuse to read back
    except ValueError:
        fail("usage", f"document would be nested deeper than {MAX_DEPTH} levels (file untouched)")
    try:
        data = (json.dumps(doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
    except UnicodeEncodeError:
        fail("usage", "document contains text that is not valid UTF-8")
    except (TypeError, ValueError):  # last line of defence; inputs are checked by _check_json
        fail("usage", "document is not representable as JSON (file untouched)")
    try:
        st = os.stat(real)
    except FileNotFoundError:
        st = None
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(dir=str(real.parent), prefix=".eyeo-", suffix=".tmp")
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            if not _WINDOWS:
                if st is None:
                    os.fchmod(f.fileno(), 0o600)
                else:
                    os.fchmod(f.fileno(), _stat.S_IMODE(st.st_mode))
                    os.fchown(f.fileno(), st.st_uid, st.st_gid)
        _replace(tmp, real)
        tmp = None
    except OSError as e:
        fail("blocked", f"cannot write {real}: {e.strerror} (file untouched)")
    finally:
        if tmp is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp)


def _write_private(path, data):
    """Atomic 0600 write of bytes (used by reveal --out). 0600 is a POSIX mode: on Windows the
    folder's ACL decides, and the notice of SPEC 10.6 says so."""
    path = Path(path)
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".eyeo-", suffix=".tmp")
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        _replace(tmp, path)
        tmp = None
    except OSError as e:
        fail("blocked", f"cannot write {path}: {e.strerror}")
    finally:
        if tmp is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
    if _WINDOWS:    # the plaintext file is not 0600 there (SPEC 10.6)
        _access_not_checked()


def stores():
    """The stores addressable by bare name: [{'name':..., 'file':...}], first directory wins."""
    seen, out = set(), []
    for d in search_dirs():
        try:
            names = sorted(os.listdir(d))
        except FileNotFoundError:
            continue
        except OSError as e:
            fail("not_found", f"cannot list {d}: {e.strerror}")
        for fn in names:
            if fn.startswith(".") or not fn.endswith(".json") or not (d / fn).is_file():
                continue
            name = fn[:-len(".json")]
            if name and name not in seen:
                seen.add(name)
                out.append({"name": name, "file": str(d / fn)})
    return sorted(out, key=lambda e: e["name"])


class Secret:
    """A hidden value read through the library. Holds the stored (encrypted) string only."""

    __slots__ = ("_stored", "_keys")

    def __init__(self, stored, keys):
        self._stored = stored
        self._keys = keys   # shared by the Secrets of one Store.get(): a two-part key is derived once

    def reveal(self, ack=None):
        """The plaintext. ack: the key id (or ids) the caller acknowledges, for a guarded key (SPEC 9.2)."""
        return self._keys.unseal(self._stored, _ids(ack))

    @property
    def keyid(self):
        return parse(self._stored)[1]

    def __str__(self):
        return "<eyeo hidden>"

    __repr__ = __str__

    def __format__(self, spec):
        return "<eyeo hidden>"

    def __reduce__(self):
        raise TypeError("eyeo.Secret cannot be pickled")

    def __reduce_ex__(self, protocol):
        raise TypeError("eyeo.Secret cannot be pickled")


def open(name_or_path, unlock=None):  # noqa: A001 -- the spec names it eyeo.open; builtin open() is not used in this file
    """Resolve a store (SPEC 4) and return a Store. A store that does not exist yet is created
    by its first write. unlock={keyid: string}: unlock strings for 'secret' keys (SPEC 9.5)."""
    s = os.fspath(name_or_path)
    if not isinstance(s, str) or s == "":
        fail("usage", "empty store name")
    if _is_path(s):
        return Store(Path(s), searched=None, autodir=False, unlock=unlock)
    dirs = search_dirs()
    for d in dirs:
        for cand in (d / s, d / f"{s}.json"):
            if cand.is_file():
                return Store(cand, searched=dirs, autodir=False, unlock=unlock)
    new = dirs[0] / (s if s.endswith(".json") else f"{s}.json")
    return Store(new, searched=dirs, autodir=True, unlock=unlock)


class Store:
    """A JSON file holding hidden values. Keeps no cached document: every call reads the file."""

    def __init__(self, file, searched, autodir, unlock=None):
        self._unlock = _check_unlock(unlock)
        self.file = Path(os.path.abspath(file))
        self.name = self.file.name[:-5] if self.file.name.endswith(".json") else self.file.name
        self._searched = searched
        self._autodir = autodir  # a bare-name store may create its search directory

    def __repr__(self):
        return f"<eyeo.Store {self.name!r} {self.file}>"

    def _real(self):
        return Path(os.path.realpath(self.file))

    def _read_real(self, real, allow_missing=False):
        try:
            data = real.read_bytes()
        except FileNotFoundError:
            if allow_missing:
                return {}
            where = f" (searched: {', '.join(str(d) for d in self._searched)})" if self._searched else ""
            fail("not_found", f"store {self.name!r} not found: {self.file}{where}")
        except OSError as e:
            fail("not_found", f"cannot read store {self.file}: {e.strerror}")
        try:
            doc = _loads(data.decode("utf-8"))  # strict: NaN/Infinity literals are not JSON
        except ValueError:
            fail("not_found", f"store {self.file} is not valid JSON")
        if not isinstance(doc, (dict, list)):
            fail("not_found", f"store {self.file} must contain a JSON object or array")
        return doc

    def _read(self):
        return self._read_real(self._real())

    def _keys(self):
        """The keys of ONE operation (and with them at most one derivation per two-part key)."""
        return _Keys(self._real(), self._unlock)

    def _update(self, fn, create=False):
        """Locked read-modify-write. fn(doc) mutates doc and returns (changed, result)."""
        real = self._real()
        if not real.exists():
            if not create:
                self._read_real(real)  # raises not_found with the search list
            if self._autodir:
                try:
                    real.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                except OSError as e:
                    fail("blocked", f"cannot create {real.parent}: {e.strerror}")
            elif not real.parent.is_dir():
                fail("not_found", f"directory {real.parent} does not exist")
        with _store_lock(real):
            doc = self._read_real(real, allow_missing=create)
            changed, result = fn(doc)
            if changed:
                _write_store(real, doc)
            return result

    # -- key choice (SPEC 3) --------------------------------------------------------------
    def _select_key(self, doc, key):
        if key is not None:
            if not isinstance(key, str) or not KEYID_RE.fullmatch(key):
                fail("usage", "invalid key id (want [a-z0-9][a-z0-9._-]{0,31})")
            return key
        ids = set()
        for _, stored in _walk_hidden(doc, [], []):
            try:
                ids.add(parse(stored)[1])
            except EyeoError:
                pass
        if len(ids) == 1:
            return next(iter(ids))
        if len(ids) > 1:
            fail("usage", f"--key required: this store uses more than one key ({', '.join(sorted(ids))})")
        if KEYID_RE.fullmatch(self.name) and find_key_file(self.name, self._real()):
            return self.name
        fail("not_found", f"no key to hide a value with: pass --key ID, or create one named {self.name!r} "
                          "(see `eyeo keygen`)")

    def _lazy_key(self, doc, key):
        """() -> (keyid, key_bytes); chosen and loaded on first call, so a no-op needs no key."""
        cache = []

        def get():
            if not cache:
                keyid = self._select_key(doc, key)
                cache.append((keyid, self._keys().cipher(keyid, writing=True)))
            return cache[0]
        return get

    def _guard(self, doc, tokens, path, force, verb="overwrite"):
        existing = try_get(doc, tokens)
        if existing is not MISSING and _contains_hidden(existing) and not force:
            what = "hidden value" if _is_hidden(existing) else "node containing hidden values"
            fail("blocked", f"refusing to {verb} {what} at {path!r} (use --force)")

    # -- shape -----------------------------------------------------------------------------
    def ls(self, path="", depth=1):
        if not isinstance(depth, int) or isinstance(depth, bool) or depth < 0:
            fail("usage", "depth must be an integer >= 0")
        tokens = parse_path(path, allow_empty=True)
        node = get_node(self._read(), tokens, path)
        if not isinstance(node, (dict, list)):
            return [self._entry(node, tokens)]
        out = []
        self._children(node, tokens, depth, out)
        return out

    def _children(self, node, tokens, depth, out):
        items = node.items() if isinstance(node, dict) else enumerate(node)
        for k, child in items:
            t = tokens + [k]
            out.append(self._entry(child, t))
            if isinstance(child, (dict, list)) and depth != 1:
                self._children(child, t, depth - 1 if depth else 0, out)

    @staticmethod
    def _entry(node, tokens):
        e = {"path": fmt_path(tokens), "key": tokens[-1]}
        if isinstance(node, (dict, list)):
            e.update(type=typename(node), hidden=False, count=len(node))
        elif _is_hidden(node):
            e.update(type="hidden", hidden=True)
            keyid = _header_keyid(node)
            if keyid is not None:
                e["keyid"] = keyid
            try:
                parse(node)
            except EyeoError:
                e["readable"] = False
        else:
            e.update(type=typename(node), hidden=False)
        return e

    def doctor(self):
        """Verify every hidden value decrypts. Returns the report; never raises for bad values."""
        doc = self._read()
        real = self._real()
        hidden = _walk_hidden(doc, [], [])
        plain = []
        _map_strings(doc, lambda s, t: plain.append(1) if not _is_hidden(s) else None)
        unreadable, readable = 0, []
        for tokens, stored in hidden:
            try:
                readable.append((tokens, stored, parse(stored)[1]))
            except EyeoError:
                unreadable += 1
        ks = self._keys()
        keys, usable = [], {}
        for keyid in sorted({k for _, _, k in readable}):
            path = find_key_file(keyid, real)
            entry = {"keyid": keyid, "file": str(path) if path else None, "found": path is not None,
                     "mode": _mode_text(path) if path else None}
            if path is not None:
                try:
                    entry["require"] = ks.file(keyid).require   # null: an old or opted-out key, no policy
                    usable[keyid] = ks.cipher(keyid)
                    if keyid in ks.mismatch:
                        entry["check"] = False                  # the unlock string fails the check value
                except EyeoError as e:
                    entry["usable"] = False
                    entry["problem"] = e.message
            keys.append(entry)
        verified = failed = no_key = 0
        for _, stored, keyid in readable:
            if keyid not in usable:
                no_key += 1
                continue
            try:
                unseal(usable[keyid], stored)
                verified += 1
            except EyeoError:
                if keyid in ks.mismatch:    # wrong unlock string: the key as given is unusable
                    no_key += 1
                else:
                    failed += 1
        report = {"store": self.name, "file": str(self.file), "mode": _mode_text(real)}
        if _WINDOWS:    # no modes there, and no check of who can read the files (SPEC 10.6)
            report["permissions_checked"] = False
        report.update(keys=keys,
                      hidden={"total": len(hidden), "verified": verified, "failed": failed, "unreadable": unreadable,
                              "no_key": no_key},
                      plain_strings=len(plain))
        return report

    # -- read ------------------------------------------------------------------------------
    def show(self, path="", values="masked", ack=None):
        """ack (key id or ids) matters only for values="reveal" under a guarded key (SPEC 9.2)."""
        if values not in VALUES_MODES:
            fail("usage", f"values must be one of {', '.join(VALUES_MODES)}")
        acks = _ids(ack)
        tokens = parse_path(path, allow_empty=True)
        node = get_node(self._read(), tokens, path)
        if values == "raw":
            return node
        if values == "reveal":
            return self._render_with(node, tokens, self._keys(), acks)
        return _transform(node, lambda s, toks: MASKED if _is_hidden(s) else _unescape(s), tokens)

    def get(self, path):
        """Data in which every hidden value is an eyeo.Secret."""
        tokens = parse_path(path, allow_empty=True)
        node = get_node(self._read(), tokens, path)
        keys = self._keys()

        def f(s, toks):
            if _is_hidden(s):
                _at(fmt_path(toks), parse, s)  # R2: unreadable is an error now, not at reveal()
                return Secret(s, keys)
            return _unescape(s)
        return _transform(node, f, tokens)

    def reveal(self, path, ack=None):
        """Plaintext value(s). ack: the key id (or ids) the caller acknowledges (SPEC 9.2)."""
        return self._reveal_paths([path], ack)[0]

    def _reveal_paths(self, paths, ack=None):
        acks = _ids(ack)
        doc = self._read()
        out = []
        for path in paths:
            tokens = parse_path(path, allow_empty=True)
            out.append((get_node(doc, tokens, path), tokens))
        keys = self._keys()
        return [self._render_with(node, tokens, keys, acks) for node, tokens in out]

    @staticmethod
    def _render_with(node, tokens, keys, acks):
        """Decrypted copy of node FOR THE CALLER: every key met is asked for its policy."""
        def f(s, toks):
            if _is_hidden(s):
                return _at(fmt_path(toks), keys.unseal, s, acks)
            return _unescape(s)
        return _transform(node, f, tokens)

    # -- write -----------------------------------------------------------------------------
    def set(self, path, value, hidden=True, key=None, force=False):
        """Returns the keyid used, or None when stored plain."""
        tokens = parse_path(path)
        _writable(tokens)
        _check_json(value)
        _reject_masked(value)

        def fn(doc):
            self._guard(doc, tokens, path, force)
            if hidden:
                keyid, kb = self._lazy_key(doc, key)()
                stored = seal(kb, keyid, value)
            else:
                keyid, stored = None, _plain_form(value)
            set_node(doc, tokens, stored)
            return True, keyid
        return self._update(fn, create=True)

    def delete(self, path, force=False):
        tokens = parse_path(path)
        _writable(tokens)

        def fn(doc):
            if try_get(doc, tokens) is MISSING:
                fail("not_found", f"nothing to delete at {path!r}")
            self._guard(doc, tokens, path, force, verb="delete")
            del_node(doc, tokens)
            return True, None
        self._update(fn)

    def hide(self, path="", node=False, key=None):
        """Hide plain values in place; returns how many values were hidden."""
        tokens = parse_path(path, allow_empty=True)
        _writable(tokens)
        if node and not tokens:
            fail("usage", "--node needs a path")

        def fn(doc):
            target = get_node(doc, tokens, path)
            getkey = self._lazy_key(doc, key)
            if _is_hidden(target):
                fail("blocked", f"value at {path!r} is already hidden")
            if isinstance(target, (dict, list)) and node:
                if _contains_hidden(target):
                    fail("blocked", f"node at {path!r} contains hidden values; refusing to hide it as one value")
                keyid, kb = getkey()
                set_node(doc, tokens, seal(kb, keyid, target))
                return True, 1
            if not isinstance(target, (dict, list)):
                keyid, kb = getkey()
                value = _unescape(target) if isinstance(target, str) else target
                set_node(doc, tokens, seal(kb, keyid, value))
                return True, 1
            count = 0

            def f(s, toks):
                nonlocal count
                if _is_hidden(s):
                    return s
                keyid, kb = getkey()
                count += 1
                return seal(kb, keyid, _unescape(s))
            new = _map_strings(target, f, tuple(tokens))
            if count == 0:
                return False, 0
            if tokens:
                set_node(doc, tokens, new)
            else:
                if isinstance(doc, dict):
                    doc.clear()
                    doc.update(new)
                else:
                    doc[:] = new
            return True, count
        return self._update(fn)

    def import_value(self, path, data, hidden=True, key=None, force=False):
        """Store `data` (a parsed JSON document) at path. Returns (keyid or None, values hidden)."""
        tokens = parse_path(path)
        _writable(tokens)
        _check_json(data)
        _reject_masked(data)

        def fn(doc):
            self._guard(doc, tokens, path, force)
            if not hidden:
                set_node(doc, tokens, _plain_form(data))
                return True, (None, 0)
            getkey = self._lazy_key(doc, key)
            count = 0

            def f(s, toks):
                nonlocal count
                if s.startswith(PREFIX):  # already in stored form: carried over untouched
                    return s
                keyid, kb = getkey()
                count += 1
                return seal(kb, keyid, s)
            new = _map_strings(data, f) if isinstance(data, (dict, list)) else f(data, [])
            set_node(doc, tokens, new)
            return True, (getkey()[0] if count else None, count)
        return self._update(fn, create=True)

    def rekey(self, old, new, ack=None):
        """Re-encrypt every hidden value that names key `old` under key `new` (SPEC 9.4). Returns
        how many. One atomic write; if any value under `old` cannot be read, nothing changes.
        Values under other keys are left alone. An `old` key guarded by 'ack' needs its acknowledgement."""
        for k in (old, new):
            if not isinstance(k, str) or not KEYID_RE.fullmatch(k):
                fail("usage", "invalid key id (want [a-z0-9][a-z0-9._-]{0,31})")
        if old == new:
            fail("usage", "rekey needs two different key ids (a key file's cipher key never changes: "
                          "make the new key with `eyeo keygen`)")
        acks = _ids(ack)

        def fn(doc):
            todo = []
            for tokens, stored in _walk_hidden(doc, [], []):
                where = fmt_path(tokens)
                try:
                    keyid = parse(stored)[1]
                except EyeoError as e:
                    if _header_keyid(stored) in (None, old):   # R2/R3: cannot rule out that it is one of ours
                        fail("crypto", f"at {where!r}: {e.message}; it may belong to key {old!r}, "
                                       "so nothing was changed")
                    continue
                if keyid == old:
                    todo.append((tokens, stored, where))
            if not todo:
                return False, 0
            keys = self._keys()
            keys.acknowledge(old, acks, f"move its values under key {new!r}")
            new_key = keys.cipher(new, writing=True)
            values = [_at(where, keys.unseal, stored) for _, stored, where in todo]
            for (tokens, _, _), value in zip(todo, values):
                set_node(doc, tokens, seal(new_key, new, value))
            return True, len(todo)
        return self._update(fn)

    # -- use -------------------------------------------------------------------------------
    def _terms(self, path, min_len):
        """[(label, string)] longest first, and the number of values skipped as too short."""
        if min_len < 1:
            fail("usage", "--min-len must be at least 1")
        tokens = parse_path(path, allow_empty=True)
        node = get_node(self._read(), tokens, path)
        keys = self._keys()
        found, seen, skipped = [], set(), 0

        def leaves(v):
            if isinstance(v, str):
                yield v
            elif isinstance(v, dict):
                for x in v.values():
                    yield from leaves(x)
            elif isinstance(v, list):
                for x in v:
                    yield from leaves(x)
        for toks, stored in _walk_hidden(node, list(tokens), []):
            label = fmt_path(toks)
            value = _at(label, keys.unseal, stored)
            for s in leaves(value):
                if len(s) < min_len:
                    skipped += 1
                elif s not in seen:
                    seen.add(s)
                    found.append((label, s))
        found.sort(key=lambda t: -len(t[1]))
        return found, skipped

    def mask(self, text, path="", token=None, min_len=3, ignore_case=False, match="exact"):
        _check_match(match)  # a bad argument is a usage error before any file or key is touched
        terms, _ = self._terms(path, min_len)
        return _masker(terms, token, ignore_case, match)(text)


def _check_match(match):
    if match not in MATCH_MODES:
        fail("usage", f"match must be one of {', '.join(MATCH_MODES)}")
    return match


def _masker(terms, token, ignore_case, match):
    """terms [(label, string)] longest first -> function(text) replacing every occurrence.

    match "exact": a value counts only where no word character (Unicode letter, digit, underscore)
    touches it on either side, so "Ann" does not match inside "Annual". "substr": anywhere.
    """
    _check_match(match)
    if not terms:
        return lambda text: text
    lead, trail = (r"(?<!\w)", r"(?!\w)") if match == "exact" else ("", "")
    rx = re.compile("|".join(f"{lead}(?P<g{i}>{re.escape(s)}){trail}" for i, (_, s) in enumerate(terms)),
                    re.IGNORECASE if ignore_case else 0)

    def repl(m):
        return token if token is not None else f"[hidden:{terms[int(m.lastgroup[1:])][0]}]"
    return lambda text: rx.sub(repl, text)


# ---------------------------------------------------------------------- output ----

def _text_scalar(v):
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, dict):
        return "{}"
    if isinstance(v, list):
        return "[]"
    return str(v)


def _text_lines(v, ind=""):
    if isinstance(v, dict) and v:
        out = []
        for k, x in v.items():
            if isinstance(x, (dict, list)) and x:
                out.append(f"{ind}{k}:")
                out.extend(_text_lines(x, ind + "  "))
            else:
                out.append(f"{ind}{k}: {_text_scalar(x)}")
        return out
    if isinstance(v, list) and v:
        out = []
        for x in v:
            if isinstance(x, (dict, list)) and x:
                sub = _text_lines(x, ind + "  ")
                out.append(f"{ind}- {sub[0].lstrip()}")
                out.extend(sub[1:])
            else:
                out.append(f"{ind}- {_text_scalar(x)}")
        return out
    return [ind + _text_scalar(v)]


def render(obj, fmt):
    """Result data -> output text, always ending in a newline."""
    if fmt == "json":
        return json.dumps(obj, ensure_ascii=False, allow_nan=False) + "\n"
    if fmt == "text":
        return "\n".join(_text_lines(obj)) + "\n"
    import yaml  # lazily; main() has already checked that it is importable
    text = yaml.safe_dump(obj, allow_unicode=True, sort_keys=False)
    return text[:-len("...\n")] if text.endswith("\n...\n") else text


def _write_out(stream, text):
    stream.write(text.encode("utf-8", "surrogateescape"))
    stream.flush()


def emit(obj, fmt):
    _write_out(sys.stdout.buffer, render(obj, fmt))


def report_error(e, fmt):
    obj = {"error": {"code": e.code, "exit": e.exit, "message": e.message}}
    if fmt == "text":
        text = f"{PROG}: {e.code}: {e.message}\n"
    else:
        text = render(obj, fmt)
    _write_out(sys.stderr.buffer, text)
    return e.exit


# ------------------------------------------------------------------------- cli ----

SHORT = """eyeo -- hidden values inside ordinary JSON files. Reading never shows a secret; only `reveal` does.

  export EYEO_UNLOCK='house=a string you choose'      a new key needs an unlock string (kept nowhere by eyeo) ...
  eyeo keygen house                                   ... or say `eyeo keygen house --unprotected`: key file alone
  eyeo ls                                   stores you can name
  eyeo ls STORE [PATH]                      what is in one (names and types, never values)
  eyeo show STORE [PATH]                    the data itself, secrets masked as "eyeo:hidden"
  eyeo exec STORE --env VAR=PATH -- sh -c 'command using "$VAR"'
                                            use a secret without seeing it (output is masked too)
  some-command | eyeo mask STORE            strip the store's secrets out of text
  printf %s "$VALUE" | eyeo set STORE PATH -          store a secret (hidden by default)
  $(eyeo reveal STORE PATH)                 plaintext -- inside a command only, never on its own

  eyeo --help        every verb             eyeo VERB --help    one verb in detail
  eyeo hint          rules for agents       SPEC.md             the full contract
"""

HINT = """# eyeo -- secret handling rules
- A store is an ordinary JSON file. Secrets in it look like "eyeo:<payload>".
  Reading it never shows them. `eyeo ls`, `eyeo show` and `eyeo get` print structure and the
  masked token "eyeo:hidden"; they never decrypt.
- Do not open store files directly to find values, and do not paste secrets into chat or commands.
- USE a secret by handing it to a program, so it never enters your context:
    eyeo exec house --env API_KEY=ha.password -- sh -c 'curl -sS -H "Authorization: Bearer $API_KEY" URL'
  The variable exists only inside `exec`: keep the command in single quotes under `sh -c`, or your
  own shell expands $API_KEY to nothing first. `exec` also masks the value if the program echoes it.
- Clean text that may contain secrets (logs, command output):   some-command | eyeo mask house
- Store a value without putting it on a command line (arguments show in the process list):
    printf %s "$VALUE" | eyeo set house ha.password -        or        eyeo set house ha.password --env VAR
- Check setup (counts only, never values):                      eyeo doctor house
- `eyeo reveal house PATH` is the ONLY verb that prints a secret. Use it in $( ) inside a command,
  never as a command of its own.
- Keys can carry a policy. "needs an unlock string" (exit 3) means the key file alone decrypts nothing:
  the string comes from whoever owns the store, through EYEO_UNLOCK_FILE=KEYID=FILE or EYEO_UNLOCK='KEYID=STRING'.
  Do not search for it, do not guess it, and never put it on a command line. Without it, `eyeo ls` and
  `eyeo show` (masked) still work.
- "is guarded" (exit 5) means the owner does not want this plaintext handed out casually, not even to a
  program through `eyeo exec`. Do NOT add --ack or set EYEO_ACK on your own initiative: stop and ask the
  owner. `eyeo mask` and `eyeo doctor` need no --ack.
- A new key: `eyeo keygen ID` wants the unlock string present (see above). `--unprotected` (key file alone
  decrypts) and `--require ack` are choices for the owner to make, not for you.
- Hygiene, not access control: whoever can read the key file (and has the unlock string, where one is
  required) can decrypt. Never commit *.key, and never store an unlock string beside its key file.
"""

REVEAL_NOTE = """The plaintext goes to stdout, wherever that leads. Run on its own by an agent, that is the
agent's own context. Usually one of these is what you want instead:

  eyeo ls STORE PATH    eyeo doctor STORE          check a value is there / decrypts (never prints it)
  eyeo exec STORE --env VAR=PATH -- sh -c '... "$VAR" ...'      use it without seeing it
  some-command "$(eyeo reveal STORE PATH)"                      pass it inside one command
"""

MASK_NOTE = """A basic filter for literal values, not a scrubber for free text. eyeo's job is hiding keyed values in
structured files; for patterns, name variants or proof that nothing slipped through, use a tool
built for that (it can read its rules through the eyeo library)."""

POLICY_NOTE = """Without --require or --unprotected: print what the key file demands (no key material).
--require ack and --unprotected edit the key file, because its cipher key stays the same. A 'secret'
policy cannot be added, removed or given another unlock string here: the cipher key depends on that
string. Make a new key (`eyeo keygen NEWID`), then `eyeo rekey STORE --from ID --to NEWID` for every
store that uses ID, `eyeo doctor` each, and only then delete the old key file."""

KEYGEN_NOTE = """A new key needs an unlock string by default, so that it is not forgotten: the key file alone
then decrypts nothing. Give the string now (it is kept nowhere; lose it and the data is lost):

  EYEO_UNLOCK_FILE=ID=FILE eyeo keygen ID      or  --unlock-file ID=FILE      or  EYEO_UNLOCK='ID=STRING'

The two explicit alternatives: --require ack (the key file decrypts, but a reveal must name the key
with --ack) and --unprotected (the key file alone decrypts; nothing else is asked)."""

REKEY_NOTE = """Every hidden value that names key OLD is decrypted and hidden again under key NEW, in one atomic
write. If any of them cannot be read, nothing is changed. Values under other keys are left alone.
Both key files must exist; each 'secret' key needs its own unlock string (KEYID=FILE names which).
This is also how a key's policy or unlock string is changed: make the new key first (`eyeo keygen`)."""

EXEC_NOTE = """Masking is line-based: a value that contains a newline, or that the child prints in another
encoding (base64, URL-encoded), is not caught. Values shorter than 3 characters are not masked.
Injected values are masked wherever they occur (substring), unlike `eyeo mask`, whose default is exact.
A value under a guarded key needs --ack KEYID: the child receives the plaintext. EYEO_ACK, EYEO_UNLOCK
and EYEO_UNLOCK_FILE are not passed on to the child."""

EPILOG = """exit codes:
  0 ok | 1 internal | 2 usage | 3 not found (also: unlock string not given) | 4 crypto / unreadable value
  (also: wrong unlock string) | 5 blocked (a write refused, or a guarded key not acknowledged)
  `exec` returns the child's exit code when the child ran.

environment: EYEO_PATH (store search dirs), EYEO_KEY_PATH (key dirs), EYEO_FORMAT (default format)
key policy:  EYEO_UNLOCK='KEYID=STRING' or EYEO_UNLOCK_FILE=KEYID=FILE[:KEYID=FILE...] (unlock string of a
             'secret' key; never a command-line argument), EYEO_ACK=KEYID[,KEYID...] (acknowledge guarded keys)
lists of directories or files are separated by ':' -- on Windows by ';'
SPEC.md has the full contract.
"""


class _Parser(argparse.ArgumentParser):
    """argparse that reports through EyeoError, and never echoes what the caller typed."""

    def parse_known_args(self, args=None, namespace=None):
        # Options may sit between positionals (`set house k --json 42`): plain argparse would give the
        # optional VALUE its empty match before it sees them. Parsers with sub-parsers cannot do this.
        if self._subparsers is not None or getattr(self, "_intermixed", False):
            return super().parse_known_args(args, namespace)
        self._intermixed = True
        try:
            return self.parse_known_intermixed_args(args, namespace)
        finally:
            self._intermixed = False

    def error(self, message):
        if message.startswith("unrecognized arguments"):
            message = f"unrecognized arguments ({len(message.split(':', 1)[-1].split())} given)"
        elif "invalid choice" in message:
            message = "invalid choice for a verb or option; see --help"
        fail("usage", message)


def _fmt_opt(p):
    p.add_argument("--format", default=argparse.SUPPRESS, metavar="json|text|yaml",
                   help="output format (also accepted before the verb)")


def _unlock_opt(p):
    p.add_argument("--unlock-file", action="append", default=[], metavar="KEYID=FILE",
                   help="read the unlock string of 'secret' key KEYID from FILE (repeatable; or "
                        "$EYEO_UNLOCK_FILE, $EYEO_UNLOCK). There is no option that takes the string itself")


def _ack_opt(p, what="hand over plaintext under"):
    p.add_argument("--ack", action="append", default=[], metavar="KEYID",
                   help=f"acknowledge: yes, {what} guarded key KEYID (repeatable; or $EYEO_ACK). "
                        "Not for an agent to add on its own initiative")


def _open(a):
    """The store named on the command line, with the unlock files given there."""
    return open(a.store, unlock=_parse_unlock_files(a.unlock_file, "--unlock-file"))


def _int_arg(name, s):
    if not re.fullmatch(r"[0-9]+", s):
        fail("usage", f"{name} needs a non-negative integer")
    return int(s)


def build_parser():
    p = _Parser(prog=PROG, description=__doc__.strip().split("\n\n")[0], epilog=EPILOG,
                formatter_class=argparse.RawDescriptionHelpFormatter, allow_abbrev=False)
    p.add_argument("--version", action="version", version=f"{PROG} {__version__}")
    p.add_argument("--format", default=None, metavar="json|text|yaml",
                   help="output format (default json; or $EYEO_FORMAT). Must come before the verb "
                        "or right after it")
    sub = p.add_subparsers(dest="verb", metavar="verb", parser_class=_Parser)

    def verb(name, help_, func, **kw):
        s = sub.add_parser(name, help=help_, description=help_, allow_abbrev=False, **kw)
        s.set_defaults(func=func)
        _fmt_opt(s)
        return s

    s = verb("ls", "list stores, or the entries of one (shape only; never loads a key)", cmd_ls)
    s.add_argument("store", nargs="?")
    s.add_argument("path", nargs="?", default="")
    s.add_argument("--depth", default="1", metavar="N", help="levels to list; 0 = all (default 1)")

    s = verb("doctor", "prove every hidden value decrypts (counts only)", cmd_doctor)
    s.add_argument("store")
    _unlock_opt(s)

    for name, help_, func in (("show", "print a subtree as data", cmd_show),
                              ("get", "print the value at PATH as data", cmd_get)):
        s = verb(name, help_, func)
        s.add_argument("store")
        s.add_argument("path", nargs="?" if name == "show" else None, default="")
        s.add_argument("--values", default="masked", metavar="masked|raw|reveal",
                       help="masked (default): hidden values show as eyeo:hidden; raw: as stored; "
                            "reveal: decrypted -- prints plaintext, same caution as `eyeo reveal`")
        _ack_opt(s)
        _unlock_opt(s)

    s = verb("reveal", "print the plaintext at PATH -- the one verb that prints a secret", cmd_reveal,
             epilog=REVEAL_NOTE, formatter_class=argparse.RawDescriptionHelpFormatter)
    s.add_argument("store")
    s.add_argument("path")
    s.add_argument("--out", metavar="FILE", help="write there (0600, atomic) instead of stdout")
    _ack_opt(s)
    _unlock_opt(s)

    s = verb("set", "store a value (hidden by default)", cmd_set)
    s.add_argument("store")
    s.add_argument("path")
    s.add_argument("value", nargs="?", help="the value, or '-' to read stdin")
    s.add_argument("--env", metavar="VAR", help="take the value from environment variable VAR")
    s.add_argument("--json", action="store_true", help="the value is JSON and keeps its type")
    s.add_argument("--plain", action="store_true", help="store readable, not hidden")
    s.add_argument("--key", metavar="ID")
    s.add_argument("--force", action="store_true", help="replace a hidden value or a node holding one")
    _unlock_opt(s)

    s = verb("del", "delete a value", cmd_del)
    s.add_argument("store")
    s.add_argument("path")
    s.add_argument("--force", action="store_true")

    s = verb("hide", "hide plain values already in a store", cmd_hide)
    s.add_argument("store")
    s.add_argument("path", nargs="?", default="")
    s.add_argument("--node", action="store_true", help="hide the container at PATH as ONE value")
    s.add_argument("--key", metavar="ID")
    _unlock_opt(s)

    s = verb("import", "store a JSON document or environment variables at PATH", cmd_import)
    s.add_argument("store")
    s.add_argument("path")
    s.add_argument("--stdin", action="store_true", help="read a JSON document from stdin")
    s.add_argument("--env", metavar="PREFIX", help="import every variable whose name starts with PREFIX")
    s.add_argument("--plain", action="store_true")
    s.add_argument("--key", metavar="ID")
    s.add_argument("--force", action="store_true")
    _unlock_opt(s)

    s = verb("keygen", "create a key file (never overwrites); by default the key needs an unlock string",
             cmd_keygen, epilog=KEYGEN_NOTE, formatter_class=argparse.RawDescriptionHelpFormatter)
    s.add_argument("id")
    s.add_argument("--dir", metavar="DIR", help="default ~/.config/eyeo/keys")
    s.add_argument("--require", metavar="secret|ack",
                   help="secret (default): an unlock string, given now and at every use; "
                        "ack: only an acknowledgement before a reveal")
    s.add_argument("--unprotected", action="store_true",
                   help="deliberately weaker: no policy, the key file alone decrypts")
    _unlock_opt(s)

    s = verb("policy", "show a key file's policy, or set it to ack / none", cmd_policy,
             epilog=POLICY_NOTE, formatter_class=argparse.RawDescriptionHelpFormatter)
    s.add_argument("id")
    s.add_argument("--dir", metavar="DIR", help="where the key file is (default $EYEO_KEY_PATH, "
                                                "else ~/.config/eyeo/keys)")
    s.add_argument("--require", metavar="ack", help="ack: a reveal must acknowledge this key")
    s.add_argument("--unprotected", action="store_true", help="deliberately weaker: remove the policy")
    _ack_opt(s, "weaken the policy of")

    s = verb("rekey", "hide every value of key OLD again under key NEW (one atomic write)", cmd_rekey,
             epilog=REKEY_NOTE, formatter_class=argparse.RawDescriptionHelpFormatter)
    s.add_argument("store")
    s.add_argument("--from", dest="old", metavar="OLD", help="key id the values name now")
    s.add_argument("--to", dest="new", metavar="NEW", help="key id to hide them under")
    _ack_opt(s, "move values out from under")
    _unlock_opt(s)

    s = verb("link", "make ~/.config/eyeo/NAME.json a symlink to FILE", cmd_link)
    s.add_argument("name")
    s.add_argument("file")

    s = verb("exec", "run a command with revealed values in its environment", cmd_exec,
             epilog=EXEC_NOTE, formatter_class=argparse.RawDescriptionHelpFormatter)
    s.usage = "eyeo exec STORE --env VAR=PATH [--env VAR=PATH ...] [--no-mask] [--ack KEYID] [--unlock-file KEYID=FILE] -- COMMAND [ARGS...]"
    s.add_argument("store")
    s.add_argument("--env", action="append", dest="envs", default=[], metavar="VAR=PATH")
    s.add_argument("--no-mask", action="store_true", help="connect the child's stdout/stderr directly")
    _ack_opt(s, "hand the child plaintext under")
    _unlock_opt(s)

    s = verb("mask", "filter: replace hidden values in stdin with [hidden:PATH]", cmd_mask,
             epilog=MASK_NOTE, formatter_class=argparse.RawDescriptionHelpFormatter)
    s.add_argument("store")
    s.add_argument("path", nargs="?", default="")
    s.add_argument("--token", metavar="TEXT", help="replacement text instead of [hidden:PATH]")
    s.add_argument("--min-len", default="3", metavar="N", help="ignore values shorter than N (default 3)")
    s.add_argument("-i", dest="ignore_case", action="store_true", help="ignore case")
    s.add_argument("--match", default="exact", metavar="exact|substr",
                   help="exact (default): only where no letter, digit or underscore touches the value, so "
                        "'Ann' is not replaced inside 'Annual' -- and a value glued to other letters or "
                        "digits is NOT caught; substr: anywhere it occurs")
    _unlock_opt(s)

    verb("hint", "print the short rules for agents", cmd_hint)
    return p


def _receipt(store, action, path, **extra):
    r = {"ok": True, "action": action, "store": store.name, "file": str(store.file), "path": path}
    r.update(extra)
    return r


def cmd_ls(a, fmt):
    if a.store is None:
        emit({"stores": stores()}, fmt)
        return
    store = open(a.store)
    entries = store.ls(a.path, _int_arg("--depth", a.depth))
    emit({"store": store.name, "file": str(store.file), "path": a.path, "entries": entries}, fmt)


def cmd_doctor(a, fmt):
    report = _open(a).doctor()
    emit(report, fmt)
    h = report["hidden"]
    if h["no_key"]:
        fail("not_found", f"{h['no_key']} value(s) have a key that is missing or unusable "
                          "(for a 'secret' key: unlock string not given, or wrong); see \"keys\" in the report")
    if h["failed"] or h["unreadable"]:
        fail("crypto", f"{h['failed']} value(s) failed to decrypt, {h['unreadable']} unreadable by this copy")


def _check_values(v):
    if v not in VALUES_MODES:
        fail("usage", f"--values must be one of {', '.join(VALUES_MODES)}")
    return v


def cmd_show(a, fmt):
    emit(_open(a).show(a.path, _check_values(a.values), ack=a.ack), fmt)


def cmd_get(a, fmt):
    if a.path == "":
        fail("usage", "get needs a PATH")
    emit(_open(a).show(a.path, _check_values(a.values), ack=a.ack), fmt)


def cmd_reveal(a, fmt):
    if a.path == "":
        fail("usage", "reveal needs a PATH")
    value = _open(a).reveal(a.path, ack=a.ack)
    if isinstance(value, str) and fmt in ("json", "text") and (a.format is None or fmt == "text"):
        text = value + "\n"
    else:
        text = render(value, fmt)
    if a.out:
        _write_private(a.out, text.encode("utf-8", "surrogateescape"))
    else:
        _write_out(sys.stdout.buffer, text)


def _read_stdin_text():
    try:
        return sys.stdin.buffer.read().decode("utf-8")
    except UnicodeDecodeError:
        fail("usage", "stdin is not valid UTF-8")


def cmd_set(a, fmt):
    sources = (a.value is not None) + (a.env is not None)
    if sources != 1:
        fail("usage", "give exactly one value source: a VALUE argument, '-' for stdin, or --env VAR")
    if a.env is not None:
        if a.env not in os.environ:
            fail("usage", f"environment variable {a.env!r} is not set")
        raw = os.environ[a.env]
    elif a.value == "-":
        raw = _chomp(_read_stdin_text())
    else:
        raw = a.value
    if a.json:
        try:
            value = _loads(raw)
        except ValueError as e:
            fail("usage", f"the value is not valid JSON ({e.__class__.__name__})")
    else:
        value = raw
    store = _open(a)
    keyid = store.set(a.path, value, hidden=not a.plain, key=a.key, force=a.force)
    extra = {"hidden": not a.plain}
    if keyid is not None:
        extra["keyid"] = keyid
    emit(_receipt(store, "set", a.path, **extra), fmt)


def cmd_del(a, fmt):
    store = open(a.store)
    store.delete(a.path, force=a.force)
    emit(_receipt(store, "del", a.path), fmt)


def cmd_hide(a, fmt):
    store = _open(a)
    n = store.hide(a.path, node=a.node, key=a.key)
    emit(_receipt(store, "hide", a.path, hidden_count=n), fmt)


def cmd_import(a, fmt):
    if (a.env is not None) == a.stdin:
        fail("usage", "import needs exactly one of --stdin or --env PREFIX")
    if a.stdin:
        try:
            data = _loads(_read_stdin_text())
        except ValueError as e:
            fail("usage", f"stdin is not valid JSON ({e.__class__.__name__})")
    else:
        if not a.env:
            fail("usage", "--env PREFIX must not be empty")
        data = {k[len(a.env):]: v for k, v in os.environ.items() if k.startswith(a.env)}
        if not data:
            fail("not_found", f"no environment variable starts with {a.env!r}")
    store = _open(a)
    keyid, n = store.import_value(a.path, data, hidden=not a.plain, key=a.key, force=a.force)
    extra = {"hidden_count": n}
    if keyid is not None:
        extra["keyid"] = keyid
    emit(_receipt(store, "import", a.path, **extra), fmt)


def _require_arg(a, allowed):
    """--require, checked against `allowed` and against --unprotected. None = not given."""
    if a.unprotected and a.require is not None:
        fail("usage", "--unprotected and --require exclude each other")
    if a.require is not None and a.require not in allowed:
        fail("usage", f"--require must be one of {', '.join(allowed)}")
    return a.require


def cmd_keygen(a, fmt):
    require = _require_arg(a, ("secret", "ack"))
    if not a.unprotected and require is None:
        require = "secret"      # SPEC 3: the default for a new key; the opt-out is spelled out
    path = keygen(a.id, a.dir, require=require, unlock=_parse_unlock_files(a.unlock_file, "--unlock-file"))
    emit({"ok": True, "action": "keygen", "keyid": a.id, "file": str(path), "require": require}, fmt)


def cmd_policy(a, fmt):
    require = _require_arg(a, ("ack", "secret"))
    if require is None and not a.unprotected:
        emit(key_policy(a.id, a.dir), fmt)
        return
    changed = set_policy(a.id, require, dir=a.dir, ack=a.ack)
    report = key_policy(a.id, a.dir)
    emit({"ok": True, "action": "policy", "keyid": a.id, "file": report["file"], "require": report["require"],
          "changed": changed}, fmt)


def cmd_rekey(a, fmt):
    if a.old is None or a.new is None:
        fail("usage", "rekey needs --from OLD and --to NEW")
    store = _open(a)
    n = store.rekey(a.old, a.new, ack=a.ack)
    emit({"ok": True, "action": "rekey", "store": store.name, "file": str(store.file), "from": a.old, "to": a.new,
          "rekeyed": n}, fmt)


def cmd_link(a, fmt):
    if not a.name or _is_path(a.name) or a.name.startswith("."):
        fail("usage", "link NAME must be a bare name (no '/', not starting with '.')")
    target = Path(os.path.abspath(a.file))
    if not target.is_file():
        fail("not_found", f"{target} is not a file")
    d = search_dirs()[0]
    link = d / f"{a.name}.json"
    try:
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.symlink(target, link)
    except FileExistsError:
        fail("blocked", f"refusing to replace existing {link}")
    except OSError as e:
        fail("blocked", f"cannot create {link}: {e.strerror}")
    emit({"ok": True, "action": "link", "name": a.name, "file": str(link), "target": str(target)}, fmt)


def _pump(src, dst, mask):
    for line in iter(src.readline, b""):
        text = line.decode("utf-8", "surrogateescape")
        _write_out(dst, mask(text))
    src.close()


def cmd_exec(a, fmt):
    if not a.tail:
        fail("usage", "exec needs '-- COMMAND [ARGS...]'")
    if not a.envs:
        fail("usage", "exec needs at least one --env VAR=PATH")
    specs, seen = [], set()
    for spec in a.envs:
        var, sep, path = spec.partition("=")
        if not sep or not ENVVAR_RE.fullmatch(var) or not path:
            fail("usage", "--env wants VAR=PATH (VAR a valid environment variable name)")
        name = var.upper() if _WINDOWS else var     # Windows: variable names ignore case
        if name in seen:
            fail("usage", f"--env names {var} twice")
        seen.add(name)
        specs.append((var, path))
    revealed = _open(a)._reveal_paths([p for _, p in specs], ack=a.ack)
    # the acknowledgement and the unlock string open more than the values asked for: they stop here
    env = {k: v for k, v in os.environ.items() if k not in (ENV_ACK, ENV_UNLOCK, ENV_UNLOCK_FILE)}
    terms = []
    for (var, path), v in zip(specs, revealed):
        text = v if isinstance(v, str) else _compact(v)
        if "\0" in text:
            fail("usage", f"the value for {var} contains a NUL byte and cannot be an environment variable")
        if _WINDOWS:    # an inherited 'PW' must not sit beside, and win over, the injected 'pw'
            for k in [k for k in env if k.upper() == var.upper()]:
                del env[k]
        env[var] = text
        if len(text) >= 3:
            terms.append((path, text))
    terms.sort(key=lambda t: -len(t[1]))
    try:
        if a.no_mask:
            proc = subprocess.Popen(a.tail, env=env)
        else:
            proc = subprocess.Popen(a.tail, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as e:
        fail("not_found", f"cannot start {a.tail[0]!r}: {e.strerror}")
    threads = []
    if not a.no_mask:
        mask = _masker(terms, None, False, "substr")  # the caller's own secrets: a miss is the failure
        for src, dst in ((proc.stdout, sys.stdout.buffer), (proc.stderr, sys.stderr.buffer)):
            t = threading.Thread(target=_pump, args=(src, dst, mask), daemon=True)
            t.start()
            threads.append(t)
    rc = proc.wait()
    for t in threads:
        t.join()
    return 128 - rc if rc < 0 else rc


def cmd_mask(a, fmt):
    min_len = _int_arg("--min-len", a.min_len)
    _check_match(a.match)  # before the store is opened: a bad flag is exit 2 whatever state the store is in
    terms, skipped = _open(a)._terms(a.path, min_len)
    if skipped:
        print(f"{PROG}: {skipped} hidden value(s) shorter than --min-len {min_len} not used", file=sys.stderr)
    mask = _masker(terms, a.token, a.ignore_case, a.match)
    if any("\n" in s for _, s in terms):  # a value spanning lines needs the whole input at once
        text = sys.stdin.buffer.read().decode("utf-8", "surrogateescape")
        _write_out(sys.stdout.buffer, mask(text))
        return
    for line in iter(sys.stdin.buffer.readline, b""):
        _write_out(sys.stdout.buffer, mask(line.decode("utf-8", "surrogateescape")))


def cmd_hint(a, fmt):
    _write_out(sys.stdout.buffer, HINT)


def _split_exec(argv):
    """Everything after the first '--' belongs to `exec` and must not reach argparse."""
    i = 0
    while i < len(argv):
        if argv[i] == "--format":
            i += 2
        elif argv[i].startswith("-"):
            i += 1
        else:
            break
    if i < len(argv) and argv[i] == "exec" and "--" in argv[i:]:
        j = argv.index("--", i)
        return argv[:j], argv[j + 1:]
    return argv, None


def _pick_format(flag):
    fmt = flag if flag is not None else os.environ.get("EYEO_FORMAT", "json")
    if fmt not in FORMATS:
        fail("usage", f"format must be one of {', '.join(FORMATS)}")
    if fmt == "yaml":
        try:
            import yaml  # noqa: F401
        except ImportError:
            fail("usage", "--format yaml needs PyYAML, which is not installed")
    return fmt


@contextlib.contextmanager
def _notices_as_warnings():
    """For one CLI run: the library's AccessNotCheckedWarning becomes an ordinary eyeo warning line
    on stderr (SPEC 6), at most once, whatever warning filters the Python running eyeo has.
    Other warnings are shown the way Python shows them. Everything is put back afterwards."""
    with warnings.catch_warnings():
        show = warnings.showwarning

        def show_eyeo(message, category, filename, lineno, file=None, line=None):
            if issubclass(category, AccessNotCheckedWarning):
                warn(str(message))
            else:
                show(message, category, filename, lineno, file, line)
        warnings.simplefilter("default", AccessNotCheckedWarning)
        warnings.showwarning = show_eyeo
        yield


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:  # bare `eyeo`: the short guide, on stderr (stdout carries results only), exit 2
        _write_out(sys.stderr.buffer, SHORT)
        return 2
    err_fmt = os.environ.get("EYEO_FORMAT") if os.environ.get("EYEO_FORMAT") in ("json", "text") else "json"
    try:
        head, tail = _split_exec(argv)
        a = build_parser().parse_args(head)
        a.tail = tail
        if a.format is not None and a.format not in FORMATS:
            fail("usage", f"--format must be one of {', '.join(FORMATS)}")
        fmt = _pick_format(a.format)
        err_fmt = fmt
        if a.verb is None:
            fail("usage", "no verb given; see eyeo --help")
        with _notices_as_warnings():
            return a.func(a, fmt) or 0
    except EyeoError as e:
        return report_error(e, err_fmt)
    except KeyboardInterrupt:
        return 130
    except Exception as e:  # never forward the message: it may quote a value
        return report_error(EyeoError("internal", f"unexpected error: {e.__class__.__name__}"), err_fmt)


if __name__ == "__main__":
    sys.exit(main())
