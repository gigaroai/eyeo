#!/usr/bin/env python3
"""Tests for eyeo (SPEC.md). Run: python3 test_eyeo.py

Every CLI call gets HOME and the working directory pointed at fresh temp directories, and
EYEO_PATH / EYEO_KEY_PATH / EYEO_FORMAT set or removed explicitly, so nothing here reads or
writes a real ~/.config. Library tests run in-process under the same isolation (os.environ is
patched for the duration of each test).

How a CLI call is made. Starting a process costs far more than the call itself, so most calls
run eyeo.main(argv) inside this process (Base._call): for the length of the call the environment
is replaced by the one a child would get, the working directory is changed, and stdin, stdout
and stderr are in-memory streams; all of it is put back afterwards. A real child process is
started where the process is what is under test:
  - classes with PROCESS = True (exit codes and messages end to end, the core promise, the
    version, the help texts) and tests marked @real_process or @shipped_kdf;
  - every `exec ... -- COMMAND` call, whose child writes to the real file descriptors;
  - run_bytes (bytes in, bytes out through real pipes), and the tests that start processes
    themselves (concurrency, the shell quick start, the lock workers).
TestHarness runs the same calls both ways and compares exit code, stdout and stderr.

The suite runs on Linux, macOS and Windows. Where a test is about something only POSIX has
(file modes, ownership, a POSIX shell as the child process) it is skipped on Windows with the
reason; TestPlatform and TestExecPortable cover the platform-dependent code on every system.

Key derivation in tests. A key with an unlock string costs one scrypt run per operation, at the
shipped cost about as much as starting the process. Most tests here are not about that cost, so
they run with a far cheaper one (FAST_KDF). The cheap setting exists only in this file: in-process
it is a mock.patch of two constants of the imported module, and a child process is started through
a launcher (_FAST_CLI) that sets the same two constants before calling eyeo.main(). eyeo.py has no
option, environment variable or file field that does this, and the shipped eyeo refuses a key file
written at the cheap cost (TestShippedKdf). Tests that are about the shipped numbers are marked
@shipped_kdf and run the unmodified eyeo.py.
"""
import base64
import contextlib
import hashlib
import io
import json
import locale
import os
import pickle
import stat
import subprocess
import sys
import tempfile
import unittest
import warnings
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
EYEO = str(HERE / "eyeo.py")
sys.path.insert(0, str(HERE))
import eyeo  # noqa: E402

from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

WINDOWS = os.name == "nt"
SEP = os.pathsep        # between the entries of $EYEO_PATH, $EYEO_KEY_PATH and $EYEO_UNLOCK_FILE
MODE_0600 = None if WINDOWS else "0600"     # what `doctor` reports as the mode of a private file (SPEC 10)

# The Windows notice (SPEC 10.6) as the CLI prints it, and what a run that loads a key file or reads an
# unlock file therefore has on stderr on this system: the notice on Windows, nothing on POSIX. The line
# ends the platform's way: warnings go through Python's text layer (SPEC 10.2).
NOTICE_LINE = f"eyeo: warning: {eyeo._ACCESS_NOTICE}{os.linesep}"
NOTICE = NOTICE_LINE if WINDOWS else ""

posix_modes = unittest.skipIf(WINDOWS, "file modes and ownership are POSIX; on Windows the directory's ACL decides")
needs_sh = unittest.skipIf(WINDOWS, "the child process here is a POSIX shell; TestExecPortable covers exec everywhere")


def _can_symlink():
    with tempfile.TemporaryDirectory() as d:
        try:
            os.symlink(os.path.join(d, "target"), os.path.join(d, "link"))
        except (OSError, NotImplementedError, AttributeError):
            return False
    return True


needs_symlink = unittest.skipUnless(_can_symlink(), "this account may not create symbolic links")


def home_vars(home):
    """The variables Path.home() reads: HOME on POSIX, USERPROFILE on Windows."""
    return {"HOME": str(home), "USERPROFILE": str(home)} if WINDOWS else {"HOME": str(home)}


def base_env(home):
    """A minimal environment for a child process whose home directory is `home`."""
    e = {"PATH": os.environ["PATH"], **home_vars(home)}
    if WINDOWS:     # a Windows process does not get far without these
        for v in ("SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP"):
            if v in os.environ:
                e[v] = os.environ[v]
    return e


def child(code):
    """A child process for `eyeo exec` that exists on every platform: this Python running `code`.
    put(text[, sys.stderr]) writes bytes, so a line ends in "\n" on Windows too."""
    return [sys.executable, "-c", "import os, sys; put = lambda s, f=sys.stdout: (f.buffer.write(s.encode('utf-8')), "
                                  "f.flush()); " + code]


PRINT_V = child("put(os.environ['V'])")     # prints $V, no newline

SECRET = "s3cr3t-EXAMPLE"
ENV_VARS = ("EYEO_PATH", "EYEO_KEY_PATH", "EYEO_FORMAT", "EYEO_ACK", "EYEO_UNLOCK", "EYEO_UNLOCK_FILE")
UNLOCK = "correct horse EXAMPLE"   # an unlock string for tests of the key policy (SPEC 9)
BAD = "eyeo:AAAA"       # an eyeo value no copy can read: far too short

# -- key derivation cost, for tests only (see the module docstring) ----------------------
SHIPPED_KDF = {"n": 1 << 15, "r": 8, "p": 1}    # written out here on purpose: a change in eyeo.py must fail a test
SHIPPED_N_RANGE = (1 << 14, 1 << 20)
FAST_KDF = {"n": 1 << 4, "r": 8, "p": 1}        # far below what the shipped eyeo accepts in a key file
_FAST = {"SCRYPT_DEFAULT": FAST_KDF, "SCRYPT_N": (FAST_KDF["n"], SHIPPED_N_RANGE[1])}
_FAST_CLI = ("import sys; sys.path.insert(0, {here!r}); import eyeo; "
             "eyeo.SCRYPT_DEFAULT = {SCRYPT_DEFAULT!r}; eyeo.SCRYPT_N = {SCRYPT_N!r}; "
             "sys.exit(eyeo.main())").format(here=str(HERE), **_FAST)
# the same launcher, with eyeo taking its Windows branches (TestPlatform): for what only a real process shows
_WINDOWS_CLI = _FAST_CLI.replace("sys.exit(", "eyeo._WINDOWS = True; eyeo.PATHSEP = ';'; sys.exit(")


def shipped_kdf(test):
    """Marks a test that must see the key derivation exactly as shipped: nothing patched, eyeo.py run as it is."""
    test.shipped_kdf = True
    return test


def real_process(test):
    """Marks a test whose CLI calls must each be a real child process (module docstring)."""
    test.real_process = True
    return test


def _memory_stream(data=None, errors="strict"):
    """What a child process has as stdin / stdout / stderr when they are pipes: a text layer in the
    locale's encoding (with the platform's newline translation on output) over a byte buffer."""
    return io.TextIOWrapper(io.BytesIO(data) if data is not None else io.BytesIO(),
                            encoding=locale.getpreferredencoding(False), errors=errors, write_through=True)


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64u_decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def craft(version=1, length=None, keyid=b"house", rest=bytes(40)):
    """Hand-built eyeo value: version || keyid_length || keyid || rest (nonce, ciphertext, tag)."""
    n = len(keyid) if length is None else length
    return "eyeo:" + b64u(bytes([version, n]) + keyid + rest)
try:
    import yaml  # noqa: F401
    HAVE_YAML = True
except ImportError:
    HAVE_YAML = False


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.home = self.root / "home"
        self.work = self.root / "work"
        self.home.mkdir()
        self.work.mkdir()
        self.cfg = self.home / ".config" / "eyeo"
        self.keys = self.cfg / "keys"
        # in-process (library) isolation
        patcher = mock.patch.dict(os.environ, home_vars(self.home))
        patcher.start()
        self.addCleanup(patcher.stop)
        for v in ENV_VARS:
            os.environ.pop(v, None)
        self.addCleanup(self._tmp.cleanup)
        # cheap key derivation unless the test is marked @shipped_kdf (module docstring)
        method = getattr(self, self._testMethodName)
        self.fast_kdf = not getattr(method, "shipped_kdf", False)
        self.process = self.PROCESS or not self.fast_kdf or getattr(method, "real_process", False)
        if self.fast_kdf:
            for name, value in _FAST.items():
                patcher = mock.patch.object(eyeo, name, dict(value) if isinstance(value, dict) else value)
                patcher.start()
                self.addCleanup(patcher.stop)

    PROCESS = False     # True: every CLI call of the class is a real child process (module docstring)

    # -- CLI helpers --------------------------------------------------------------------
    def _env(self, env):
        e = {**base_env(self.home), "PYTHONDONTWRITEBYTECODE": "1"}
        for v in ENV_VARS:  # explicit: nothing leaks in from the developer's shell
            e.pop(v, None)
        for k, v in (env or {}).items():
            if v is None:
                e.pop(k, None)
            else:
                e[k] = v
        return e

    def _cli(self, *args):
        """The command line of one eyeo run: eyeo.py itself, or the launcher with the cheap key derivation."""
        return [sys.executable, "-c", _FAST_CLI, *args] if self.fast_kdf else [sys.executable, EYEO, *args]

    def _call(self, args, stdin, env, cwd):
        """eyeo.main(args) in this process, seen from outside like a child: (exit code, stdout, stderr)
        as bytes. Environment, working directory and the three streams are the call's own and are put
        back afterwards; eyeo keeps no state between calls (it reads the environment at each use)."""
        out, err = _memory_stream(), _memory_stream(errors="backslashreplace")
        before = os.getcwd()
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(sys, "argv", [EYEO, *args]), \
                mock.patch.object(sys, "stdin", _memory_stream(stdin or b"")), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            os.chdir(cwd)
            try:
                code = eyeo.main()      # argv from sys.argv, as in `if __name__ == "__main__": sys.exit(main())`
            except SystemExit as e:     # argparse leaves this way for --help and --version
                code = e.code
            finally:
                os.chdir(before)
        if code is not None and not isinstance(code, int):
            raise AssertionError(f"{args}: eyeo.main() ended with {code!r}; sys.exit() would print that")
        return subprocess.CompletedProcess([EYEO, *args], code or 0, out.buffer.getvalue(), err.buffer.getvalue())

    def _run(self, args, stdin, env, cwd, process=False):
        """One CLI call, bytes in and out. A child process if asked for, if the test or its class is
        marked for it, or if the call is `exec ... -- COMMAND` (the command inherits the real file
        descriptors, which an in-process call cannot capture)."""
        if process or self.process or ("exec" in args and "--" in args):
            return subprocess.run(self._cli(*args), cwd=str(cwd), input=stdin, capture_output=True, env=self._env(env))
        # a child whose output is a pipe lays out --help for 80 columns; in this process argparse would
        # ask the terminal the tests were started from
        return self._call(args, stdin, {"COLUMNS": "80", **self._env(env)}, str(cwd))

    def run_eyeo(self, *args, stdin=None, env=None, cwd=None):
        # bytes both ways, UTF-8 by hand: text mode would turn "\n" into "\r\n" on Windows, and decode by locale
        r = self._run(args, None if stdin is None else stdin.encode("utf-8"), env, cwd or self.work)
        r.stdout, r.stderr = r.stdout.decode("utf-8"), r.stderr.decode("utf-8")
        return r

    def run_bytes(self, *args, stdin=b"", env=None):
        """Always a real child process: what goes through real pipes, byte for byte."""
        return self._run(args, stdin, env, self.work, process=True)

    def ok(self, *args, **kw):
        r = self.run_eyeo(*args, **kw)
        self.assertEqual(r.returncode, 0, f"{args}: rc={r.returncode} stderr={r.stderr}")
        return r

    def okj(self, *args, **kw):
        return json.loads(self.ok(*args, **kw).stdout)

    @staticmethod
    def error_of(r):
        for line in r.stderr.splitlines():
            if line.startswith('{"error"'):
                return json.loads(line)["error"]
        raise AssertionError(f"no error object on stderr: {r.stderr!r}")

    def fails(self, exit_code, name, *args, **kw):
        """Run expecting a failure; checks exit code, empty stdout, the stderr error object. Returns it."""
        r = self.run_eyeo(*args, **kw)
        self.assertEqual(r.returncode, exit_code, f"{args}: rc={r.returncode} stderr={r.stderr}")
        self.assertEqual(r.stdout, "", f"{args}: error must leave stdout empty")
        err = self.error_of(r)
        self.assertEqual((err["code"], err["exit"]), (name, exit_code))
        self.assertIsInstance(err["message"], str)
        return err

    def keygen(self, keyid="house", *opts, **kw):
        """A key with NO policy unless options say otherwise: most tests are about something else.
        The default of `eyeo keygen` (an unlock string) has its own tests in TestKeyPolicy."""
        return self.okj("keygen", keyid, *(opts or ("--unprotected",)), **kw)

    def store_file(self, name="house"):
        return self.cfg / f"{name}.json"

    def read_store(self, name="house"):
        return json.loads(self.store_file(name).read_text(encoding="utf-8"))

    def assert_link(self, link, target, msg=None):
        self.assertTrue(link.is_symlink(), msg)
        if WINDOWS:     # readlink may answer with an extended-length path there
            self.assertTrue(os.path.samefile(link, target), msg)
        else:
            self.assertEqual(os.readlink(link), str(target), msg)

    def assert_mode(self, path, mode):
        """The file has exactly these permission bits -- where there are any: on Windows there is
        nothing to compare (SPEC 10), and this checks only that the file exists."""
        self.assertTrue(Path(path).exists(), path)
        if not WINDOWS:
            self.assertEqual(stat.S_IMODE(Path(path).stat().st_mode), mode, path)

    def write_store(self, path, doc, mode=None):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(doc, indent=2) + "\n")
        if mode is not None:
            os.chmod(path, mode)
        return path

    def fresh(self, keyid="house"):
        self.keygen(keyid)
        return keyid


# ---------------------------------------------------------------------------------------
class TestVerbs(Base):
    """Every verb's happy path and JSON output shape."""

    def test_keygen(self):
        r = self.keygen("house")
        self.assertEqual(set(r), {"ok", "action", "keyid", "file", "require"})
        self.assertEqual((r["ok"], r["action"], r["keyid"], r["require"]), (True, "keygen", "house", None))
        kf = Path(r["file"])
        self.assertEqual(kf, self.keys / "house.key")
        self.assert_mode(kf, 0o600)
        doc = json.loads(kf.read_text())
        self.assertEqual((doc["id"], doc["algo"]), ("house", "aes256gcm"))
        self.assertEqual(len(base64.b64decode(doc["key"], validate=True)), 32)
        self.assertRegex(doc["created"], r"^\d{4}-\d\d-\d\d$")
        self.assertNotIn(doc["key"], json.dumps(r))
        # --dir
        d = self.root / "elsewhere"
        r2 = self.okj("keygen", "other", "--dir", str(d), "--unprotected")
        self.assertEqual(Path(r2["file"]), d / "other.key")
        # never overwrites
        self.fails(5, "blocked", "keygen", "house", "--unprotected")
        self.fails(2, "usage", "keygen", "Bad Id", "--unprotected")

    def test_set_receipts_and_get_show(self):
        self.fresh()
        r = self.okj("set", "house", "ha.password", SECRET)
        self.assertEqual(r, {"ok": True, "action": "set", "store": "house", "file": str(self.store_file()),
                             "path": "ha.password", "hidden": True, "keyid": "house"})
        r = self.okj("set", "house", "ha.username", "bob", "--plain")
        self.assertEqual(r, {"ok": True, "action": "set", "store": "house", "file": str(self.store_file()),
                             "path": "ha.username", "hidden": False})
        self.assertEqual(self.okj("show", "house"), {"ha": {"password": "eyeo:hidden", "username": "bob"}})
        self.assertEqual(self.okj("show", "house", "ha"), {"password": "eyeo:hidden", "username": "bob"})
        self.assertEqual(self.okj("get", "house", "ha.password"), "eyeo:hidden")
        self.assertEqual(self.okj("get", "house", "ha.username"), "bob")
        raw = self.okj("show", "house", "--values", "raw")
        self.assertRegex(raw["ha"]["password"], r"^eyeo:[A-Za-z0-9_-]+$")
        self.assertEqual(self.okj("show", "house", "--values", "reveal"),
                         {"ha": {"password": SECRET, "username": "bob"}})
        self.assertEqual(self.okj("get", "house", "ha.password", "--values", "reveal"), SECRET)

    def test_ls_shapes(self):
        self.fresh()
        self.ok("set", "house", "ha.username", "bob", "--plain")
        self.ok("set", "house", "ha.password", SECRET)
        self.ok("set", "house", "ha.hosts", '["a","b"]', "--json", "--plain")
        self.ok("set", "house", "n", "7", "--json", "--plain")
        top = self.okj("ls", "house")
        self.assertEqual(set(top), {"store", "file", "path", "entries"})
        self.assertEqual((top["store"], top["path"]), ("house", ""))
        self.assertEqual(top["entries"], [{"path": "ha", "key": "ha", "type": "object", "hidden": False, "count": 3},
                                          {"path": "n", "key": "n", "type": "number", "hidden": False}])
        ha = self.okj("ls", "house", "ha")
        self.assertEqual(ha["path"], "ha")
        self.assertEqual(ha["entries"], [
            {"path": "ha.username", "key": "username", "type": "string", "hidden": False},
            {"path": "ha.password", "key": "password", "type": "hidden", "hidden": True, "keyid": "house"},
            {"path": "ha.hosts", "key": "hosts", "type": "array", "hidden": False, "count": 2}])
        flat = self.okj("ls", "house", "--depth", "0")["entries"]
        self.assertEqual([e["path"] for e in flat],
                         ["ha", "ha.username", "ha.password", "ha.hosts", "ha.hosts[0]", "ha.hosts[1]", "n"])
        two = self.okj("ls", "house", "--depth", "2")["entries"]
        self.assertEqual([e["path"] for e in two], ["ha", "ha.username", "ha.password", "ha.hosts", "n"])
        one = self.okj("ls", "house", "ha.password")["entries"]
        self.assertEqual(len(one), 1)
        self.assertEqual(one[0]["type"], "hidden")
        self.assertEqual(self.okj("ls", "house", "ha.username")["entries"][0]["type"], "string")
        self.fails(3, "not_found", "ls", "house", "nope")

    def test_ls_without_store_lists_stores(self):
        self.write_store(self.cfg / "b.json", {})
        self.write_store(self.cfg / "a.json", {})
        (self.cfg / "notes.txt").write_text("x")
        self.assertEqual(self.okj("ls"), {"stores": [{"name": "a", "file": str(self.cfg / "a.json")},
                                                     {"name": "b", "file": str(self.cfg / "b.json")}]})

    def test_ls_never_loads_a_key(self):
        self.fresh()
        self.ok("set", "house", "k", SECRET)
        (self.keys / "house.key").unlink()
        self.ok("ls", "house")
        self.ok("show", "house")
        self.ok("show", "house", "--values", "raw")
        self.fails(3, "not_found", "show", "house", "--values", "reveal")

    def test_reveal_output(self):
        self.fresh()
        self.ok("set", "house", "pw", SECRET)
        self.ok("set", "house", "num", "42", "--json")
        self.ok("set", "house", "obj", '{"a":"x","b":[1,2]}', "--json")
        self.ok("set", "house", "plain", "open", "--plain")
        self.assertEqual(self.ok("reveal", "house", "pw").stdout, SECRET + "\n")
        self.assertEqual(self.ok("--format", "json", "reveal", "house", "pw").stdout, json.dumps(SECRET) + "\n")
        self.assertEqual(self.ok("reveal", "house", "pw", env={"EYEO_FORMAT": "json"}).stdout, SECRET + "\n",
                         "$EYEO_FORMAT is not an explicit --format")
        self.assertEqual(self.ok("reveal", "house", "pw", "--format", "text").stdout, SECRET + "\n")
        self.assertEqual(json.loads(self.ok("reveal", "house", "num").stdout), 42)
        self.assertEqual(json.loads(self.ok("reveal", "house", "obj").stdout), {"a": "x", "b": [1, 2]})
        self.assertEqual(self.ok("reveal", "house", "plain").stdout, "open\n")
        # plain values need no key
        (self.keys / "house.key").unlink()
        self.assertEqual(self.ok("reveal", "house", "plain").stdout, "open\n")
        self.fails(3, "not_found", "reveal", "house", "pw")

    def test_reveal_out_file(self):
        self.fresh()
        self.ok("set", "house", "pw", SECRET)
        out = self.root / "out.txt"
        r = self.ok("reveal", "house", "pw", "--out", str(out))
        self.assertEqual(r.stdout, "")
        self.assertEqual(out.read_text(), SECRET + "\n")
        self.assert_mode(out, 0o600)

    def test_set_sources(self):
        self.fresh()
        self.ok("set", "house", "a", "-", stdin=SECRET + "\n")
        self.assertEqual(self.ok("reveal", "house", "a").stdout, SECRET + "\n")
        self.ok("set", "house", "b", "-", stdin="two\n\n")  # exactly one trailing newline dropped
        self.assertEqual(self.okj("show", "house", "b", "--values", "reveal"), "two\n")
        self.ok("set", "house", "c", "--env", "MY_SECRET", env={"MY_SECRET": "from-env"})
        self.assertEqual(self.ok("reveal", "house", "c").stdout, "from-env\n")
        self.fails(2, "usage", "set", "house", "d")                                   # no source
        self.fails(2, "usage", "set", "house", "d", "x", "--env", "MY_SECRET", env={"MY_SECRET": "v"})
        self.fails(2, "usage", "set", "house", "d", "--env", "NOT_SET_ANYWHERE")

    def test_options_may_sit_between_positionals(self):
        self.fresh()
        self.ok("set", "house", "a", "--json", "42")
        self.ok("set", "house", "b", "--plain", "x", "--force")
        self.ok("set", "house", "c", "--plain", "--", "-dash")
        self.assertEqual(self.okj("show", "house", "--values", "reveal"), {"a": 42, "b": "x", "c": "-dash"})

    def test_set_json_and_append(self):
        self.write_store(self.cfg / "arr.json", [])
        self.ok("set", "arr", "[0]", "first", "--plain")
        self.ok("set", "arr", "[1]", "second", "--plain")
        self.assertEqual(json.loads((self.cfg / "arr.json").read_text()), ["first", "second"])
        self.assertEqual(self.okj("show", "arr", "[-1]"), "second")
        self.fails(3, "not_found", "set", "arr", "[5]", "x", "--plain")
        self.fails(2, "usage", "set", "arr", "[-1]", "x", "--plain")  # negative: reading only
        self.fails(2, "usage", "set", "arr", "[0]", "{bad", "--json", "--plain")

    def test_del(self):
        self.fresh()
        self.ok("set", "house", "a", "1", "--json", "--plain")
        self.ok("set", "house", "z", "null", "--json", "--plain")
        r = self.okj("del", "house", "a")
        self.assertEqual(r, {"ok": True, "action": "del", "store": "house", "file": str(self.store_file()),
                             "path": "a"})
        self.ok("del", "house", "z")  # a present null is deletable
        self.assertEqual(self.read_store(), {})
        self.fails(3, "not_found", "del", "house", "z")

    def test_hide_verb(self):
        self.fresh()
        self.write_store(self.store_file(), {"u": "bob", "n": 3, "t": True, "z": None, "l": ["x", 4, {"k": "v"}]})
        r = self.okj("hide", "house")
        self.assertEqual(r, {"ok": True, "action": "hide", "store": "house", "file": str(self.store_file()),
                             "path": "", "hidden_count": 3})
        doc = self.read_store()
        self.assertEqual((doc["n"], doc["t"], doc["z"], doc["l"][1]), (3, True, None, 4))
        self.assertTrue(all(eyeo._is_hidden(x) for x in (doc["u"], doc["l"][0], doc["l"][2]["k"])))
        self.assertEqual(self.okj("hide", "house")["hidden_count"], 0)       # already hidden: skipped
        self.assertEqual(self.okj("show", "house", "--values", "reveal")["u"], "bob")

    def test_hide_scalar_node_and_guards(self):
        self.fresh()
        self.write_store(self.store_file(), {"n": 3, "pair": {"a": "x", "b": 2}, "s": "one",
                                             "bad": BAD, "esc": "eyeo::eyeo:lit"})
        self.assertEqual(self.okj("hide", "house", "n")["hidden_count"], 1)   # a plain scalar of any type
        self.assertEqual(self.okj("show", "house", "n", "--values", "reveal"), 3)
        self.assertEqual(self.okj("hide", "house", "pair", "--node")["hidden_count"], 1)
        self.assertEqual(self.okj("show", "house", "pair", "--values", "reveal"), {"a": "x", "b": 2})
        self.fails(5, "blocked", "hide", "house", "n")                        # already hidden
        self.write_store(self.store_file(), {"c": {"a": "x"}})
        self.ok("hide", "house", "c.a")
        self.fails(5, "blocked", "hide", "house", "c", "--node")             # holds a hidden value
        self.fails(2, "usage", "hide", "house", "--node")                    # whole-document --node
        # unreadable values are skipped, not hidden a second time (R2); escaped strings hide as their literal
        self.write_store(self.store_file(), {"bad": BAD, "esc": "eyeo::eyeo:lit", "s": "one"})
        self.assertEqual(self.okj("hide", "house")["hidden_count"], 2)
        self.assertEqual(self.read_store()["bad"], BAD)
        self.assertEqual(self.ok("reveal", "house", "esc").stdout, "eyeo:lit\n")

    def test_import_stdin_and_env(self):
        self.fresh()
        carried = eyeo.seal(bytes(32), "house", "kept")
        doc = {"a": SECRET, "n": 5, "nest": {"b": "x"}, "have": carried, "bad": BAD}
        r = self.okj("import", "house", "cfg", "--stdin", stdin=json.dumps(doc))
        self.assertEqual(r, {"ok": True, "action": "import", "store": "house", "file": str(self.store_file()),
                             "path": "cfg", "hidden_count": 2, "keyid": "house"})
        stored = self.read_store()["cfg"]
        self.assertEqual((stored["n"], stored["have"], stored["bad"]), (5, carried, BAD))
        self.assertTrue(eyeo._is_hidden(stored["a"]) and eyeo._is_hidden(stored["nest"]["b"]))
        self.assertNotEqual(stored["a"], SECRET)
        self.fails(5, "blocked", "import", "house", "cfg", "--stdin", stdin="{}")
        self.ok("import", "house", "cfg", "--stdin", "--force", stdin='{"plain":"p"}')
        # --env PREFIX (prefix removed); --plain stores as given
        e = {"APP_TOKEN": "tok-1234", "APP_NAME": "demo", "OTHER": "x"}
        r = self.okj("import", "house", "app", "--env", "APP_", env=e)
        self.assertEqual(r["hidden_count"], 2)
        self.assertEqual(self.okj("show", "house", "app", "--values", "reveal"), {"TOKEN": "tok-1234", "NAME": "demo"})
        self.ok("import", "house", "pl", "--env", "APP_", "--plain", env=e)
        self.assertEqual(self.read_store()["pl"], {"TOKEN": "tok-1234", "NAME": "demo"})
        self.fails(3, "not_found", "import", "house", "zz", "--env", "NO_SUCH_PREFIX_")
        self.fails(2, "usage", "import", "house", "zz")

    @needs_symlink
    def test_link_verb_shape(self):
        target = self.write_store(self.root / "app" / "config.json", {"a": 1})
        r = self.okj("link", "myapp", str(target))
        self.assertEqual(r, {"ok": True, "action": "link", "name": "myapp", "file": str(self.cfg / "myapp.json"),
                             "target": str(target)})
        self.fails(5, "blocked", "link", "myapp", str(target))
        self.fails(3, "not_found", "link", "ghost", str(self.root / "nope.json"))

    def test_hint(self):
        r = self.ok("hint")
        self.assertIn("eyeo exec", r.stdout)
        self.assertEqual(self.ok("--format", "json", "hint").stdout, r.stdout, "hint is text, always")

    def test_doctor_report(self):
        self.fresh()
        self.ok("set", "house", "a", SECRET)
        self.ok("set", "house", "b.c", "second")
        self.ok("set", "house", "p", "plain one", "--plain")
        r = self.okj("doctor", "house")
        self.assertEqual(r["store"], "house")
        self.assertEqual(r["mode"], MODE_0600)
        self.assertEqual(r["keys"], [{"keyid": "house", "file": str(self.keys / "house.key"), "found": True,
                                      "mode": MODE_0600, "require": None}])
        self.assertEqual(r["hidden"], {"total": 2, "verified": 2, "failed": 0, "unreadable": 0, "no_key": 0})
        self.assertEqual(r["plain_strings"], 1)

    def test_doctor_failures(self):
        self.fresh()
        self.ok("set", "house", "a", SECRET)
        # wrong key bytes under the same id: failed, exit 4, report still on stdout
        (self.keys / "house.key").unlink()
        self.keygen("house")
        r = self.run_eyeo("doctor", "house")
        self.assertEqual(r.returncode, 4)
        self.assertEqual(json.loads(r.stdout)["hidden"],
                         {"total": 1, "verified": 0, "failed": 1, "unreadable": 0, "no_key": 0})
        self.assertEqual(self.error_of(r)["code"], "crypto")
        # unreadable value: exit 4
        self.write_store(self.store_file(), {"a": BAD})
        r = self.run_eyeo("doctor", "house")
        self.assertEqual(r.returncode, 4)
        self.assertEqual(json.loads(r.stdout)["hidden"]["unreadable"], 1)
        # missing key: no_key, not failed; exit 3, report still on stdout
        good = eyeo.seal(bytes(32), "house", "x")
        self.write_store(self.store_file(), {"a": good, "b": BAD})
        (self.keys / "house.key").unlink()
        r = self.run_eyeo("doctor", "house")
        self.assertEqual(r.returncode, 3, "no_key wins over unreadable")
        rep = json.loads(r.stdout)
        self.assertEqual(rep["keys"], [{"keyid": "house", "file": None, "found": False, "mode": None}])
        self.assertEqual(rep["hidden"], {"total": 2, "verified": 0, "failed": 0, "unreadable": 1, "no_key": 1})
        self.assertEqual(self.error_of(r)["code"], "not_found")
        # an unusable key file (unknown algo) also counts as no_key
        self.keygen("house")
        kf = self.keys / "house.key"
        kf.write_text(json.dumps({**json.loads(kf.read_text()), "algo": "rot13"}))
        os.chmod(kf, 0o600)
        r = self.run_eyeo("doctor", "house")
        self.assertEqual(r.returncode, 3)
        self.assertEqual(json.loads(r.stdout)["hidden"]["no_key"], 1)
        self.assertEqual(json.loads(r.stdout)["hidden"]["failed"], 0)


# ---------------------------------------------------------------------------------------
class TestErrors(Base):
    PROCESS = True

    def test_exit_2_usage(self):
        self.fresh()
        self.fails(2, "usage", "bogus-verb")
        self.fails(2, "usage", "--format", "json")                        # options but no verb
        self.fails(2, "usage", "show")                                    # missing STORE
        self.fails(2, "usage", "get", "house", "")                        # get needs a PATH
        self.fails(2, "usage", "show", "house", "a..b")                   # bad path
        self.fails(2, "usage", "show", "house", "--values", "nope")
        self.fails(2, "usage", "--format", "xml", "ls")
        self.fails(2, "usage", "ls", env={"EYEO_FORMAT": "xml"})
        self.fails(2, "usage", "ls", "house", "--depth", "x")
        self.fails(2, "usage", "exec", "house", "--env", "A=a")           # no `-- COMMAND`

    def test_exit_3_not_found(self):
        self.fresh()
        err = self.fails(3, "not_found", "show", "ghost")
        self.assertIn(str(self.cfg), err["message"])                      # names where it looked
        self.ok("set", "house", "a", "x", "--plain")
        self.fails(3, "not_found", "get", "house", "a.b.c")
        self.fails(3, "not_found", "reveal", "house", "missing")
        self.fails(3, "not_found", "exec", "house", "--env", "A=a", "--", "/no/such/program-eyeo")
        self.fails(3, "not_found", "ls", "/no/such/dir/x.json")

    def test_exit_4_crypto(self):
        self.fresh()
        self.write_store(self.store_file(), {"a": BAD, "b": "plain"})
        self.fails(4, "crypto", "show", "house", "--values", "reveal")
        self.fails(4, "crypto", "reveal", "house", "a")
        self.fails(4, "crypto", "exec", "house", "--env", "A=a", "--", "true")
        # wrong key
        self.ok("set", "house", "ok", SECRET, "--plain")
        self.write_store(self.store_file(), {"a": eyeo.seal(bytes(32), "house", "x")})
        self.fails(4, "crypto", "reveal", "house", "a")
        # key file id must equal the file name stem
        kf = self.keys / "house.key"
        doc = json.loads(kf.read_text())
        doc["id"] = "other"
        kf.write_text(json.dumps(doc))
        self.fails(4, "crypto", "reveal", "house", "a")

    def test_exit_5_blocked(self):
        self.fresh()
        self.ok("set", "house", "a.b", SECRET)
        self.fails(5, "blocked", "set", "house", "a.b", "x")
        self.fails(5, "blocked", "set", "house", "a", "x", "--plain")     # a node that holds a hidden value
        self.fails(5, "blocked", "del", "house", "a")
        self.fails(5, "blocked", "import", "house", "a", "--stdin", stdin="{}")
        self.ok("set", "house", "a.b", "new", "--force")
        self.assertEqual(self.ok("reveal", "house", "a.b").stdout, "new\n")
        self.ok("del", "house", "a", "--force")

    @posix_modes
    def test_unwritable_directory_is_exit_5(self):
        if os.geteuid() == 0:
            self.skipTest("root ignores directory permissions")
        d = self.root / "ro"
        d.mkdir()
        f = self.write_store(d / "s.json", {"a": 1})
        os.chmod(d, 0o500)
        try:
            self.fails(5, "blocked", "set", str(f), "b", "x", "--plain")
            self.assertEqual(json.loads(f.read_text()), {"a": 1})
        finally:
            os.chmod(d, 0o700)

    def test_non_json_store(self):
        p = self.root / "bad.json"
        p.write_text("{not json")
        err = self.fails(3, "not_found", "show", str(p))
        self.assertIn("not valid JSON", err["message"])
        p.write_text('"just a string"')
        self.fails(3, "not_found", "show", str(p))


# ---------------------------------------------------------------------------------------
class TestCorePromise(Base):
    PROCESS = True

    def test_no_command_prints_the_secret_except_reveal(self):
        self.fresh()
        self.ok("set", "house", "ha.password", SECRET)
        self.ok("set", "house", "ha.user", "bob", "--plain")
        self.ok("set", "house", "list[0]", SECRET)
        self.ok("set", "house", "obj", json.dumps({"inner": SECRET, "n": 1}), "--json")
        commands = [
            (("ls",), None), (("ls", "house"), None), (("ls", "house", "--depth", "0"), None),
            (("ls", "house", "ha"), None), (("ls", "house", "ha.password"), None), (("ls", "house", "obj"), None),
            (("show", "house"), None), (("show", "house", "ha"), None),
            (("show", "house", "--values", "masked"), None), (("show", "house", "--values", "raw"), None),
            (("get", "house", "ha.password"), None), (("get", "house", "obj", "--values", "raw"), None),
            (("get", "house", "obj"), None), (("doctor", "house"), None),
            (("--format", "text", "show", "house"), None), (("--format", "text", "ls", "house", "--depth", "0"), None),
            (("show", "house", "--format", "text"), None),
            # write receipts
            (("set", "house", "other", "v", "--plain"), None), (("set", "house", "n2", "x"), None),
            (("hide", "house", "other"), None), (("del", "house", "n2"), None),
            (("import", "house", "imp", "--stdin"), json.dumps({"x": SECRET})),
            (("import", "house", "imp2", "--env", "IMP_"), None),
            # errors, including ones that carry the secret on the command line
            (("set", "house", "ha.password", SECRET), None), (("set", "house", "ha", SECRET, "--plain"), None),
            (("set", "house", "z", "eyeo:hidden"), None), (("del", "house", "ha"), None),
            (("show", "house", "ha", SECRET), None), (("show", "house", "--values", SECRET), None),
            ((SECRET,), None), (("hide", "house", "ha.password"), None),
            (("set", "house", "q", "x", "--json"), None),
            (("import", "house", "j", "--stdin"), SECRET),              # invalid JSON on stdin that IS the secret
            (("set", "house", "j", SECRET, "--json"), None),            # invalid JSON argument that IS the secret
            # use verbs filter it
            (("mask", "house"), f"token {SECRET} end\n"),
            (("exec", "house", "--env", "PW=ha.password", "--",
              *child("put(os.environ['PW'] + '\\n'); put(os.environ['PW'] + '\\n', sys.stderr)")), None),
        ]
        for args, stdin in commands:
            r = self.run_eyeo(*args, stdin=stdin, env={"IMP_KEY": SECRET})
            self.assertNotIn(SECRET, r.stdout, f"stdout of {args}")
            self.assertNotIn(SECRET, r.stderr, f"stderr of {args}")
        # the secret really is in the store, encrypted, and only reveal paths show it
        self.assertNotIn(SECRET, self.store_file().read_text())
        self.assertIn(SECRET, self.ok("reveal", "house", "ha.password").stdout)
        self.assertIn(SECRET, self.ok("show", "house", "--values", "reveal").stdout)
        self.assertIn(SECRET, self.ok("get", "house", "obj", "--values", "reveal").stdout)
        self.assertIn(SECRET, self.ok("exec", "house", "--env", "PW=ha.password", "--no-mask", "--",
                                      *child("put(os.environ['PW'] + '\\n')")).stdout)


# ---------------------------------------------------------------------------------------
class TestValueFormat(Base):
    def test_r1_any_eyeo_prefix_is_an_eyeo_value(self):
        self.fresh()
        self.write_store(self.store_file(), {"a": "eyeo:whatever", "b": "eyeo:", "c": "eyeo:v1:x", "d": "eyeo::lit",
                                             "e": "xeyeo:not"})
        ents = {e["key"]: e for e in self.okj("ls", "house")["entries"]}
        for k in "abc":
            self.assertTrue(ents[k]["hidden"], k)
        self.assertFalse(ents["d"]["hidden"])      # the escape is plain
        self.assertFalse(ents["e"]["hidden"])      # only a string that STARTS with eyeo: counts
        self.assertEqual(self.okj("show", "house", "d"), "lit")

    def test_r2_unreadable_is_error_never_plain_never_rehidden(self):
        self.fresh()
        good = eyeo.seal(bytes(32), "house", "x")
        raw = b64u_decode(good[5:])
        bad = ["eyeo:hidden", BAD, "eyeo:", "eyeo:ab*d", good + "=", craft(version=2), craft(length=0),
               craft(length=33, keyid=b"a" * 33), craft(length=50), craft(keyid=b"House"),
               craft(rest=bytes(27)), "eyeo:" + b64u(raw)[:-1] + "%"]
        for v in bad:
            self.write_store(self.store_file(), {"v": v})
            e = self.okj("ls", "house")["entries"][0]
            self.assertTrue(e["hidden"], v)
            self.assertIs(e["readable"], False, v)
            self.fails(4, "crypto", "reveal", "house", "v")
            self.fails(4, "crypto", "show", "house", "--values", "reveal")
            self.fails(5, "blocked", "set", "house", "v", "x")                  # not overwritten without --force
            self.assertEqual(self.okj("hide", "house")["hidden_count"], 0)      # not hidden a second time
            self.assertEqual(self.read_store()["v"], v)
            self.assertEqual(self.okj("show", "house")["v"], "eyeo:hidden")     # shape/masked still work
        # the masked token is recognised by exact comparison, before any decoding
        with self.assertRaises(eyeo.EyeoError) as cm:
            eyeo.parse("eyeo:hidden")
        self.assertEqual(cm.exception.exit, 4)

    def test_r3_untrusted_header_bytes_are_not_echoed(self):
        self.fresh()
        for evil in (b"\x1b[31mX", b"Ho use", b"\xff\xfe\xfd"):
            self.write_store(self.store_file(), {"v": craft(keyid=evil)})
            err = self.fails(4, "crypto", "reveal", "house", "v")
            self.assertNotIn("\x1b", err["message"])
            self.assertNotIn("Ho use", err["message"])
            self.assertNotIn("keyid", self.okj("ls", "house")["entries"][0])
        # a keyid that matches the pattern is listed, readable or not
        self.write_store(self.store_file(), {"w": craft(keyid=b"ok.id-1"), "x": craft(version=9, keyid=b"newer")})
        ents = {e["key"]: e for e in self.okj("ls", "house")["entries"]}
        self.assertEqual(ents["w"]["keyid"], "ok.id-1")
        self.assertEqual(ents["x"]["keyid"], "newer")
        self.assertIs(ents["x"]["readable"], False)
        self.assertNotIn("readable", ents["w"])

    def test_escape_roundtrip(self):
        self.fresh()
        self.ok("set", "house", "p", "eyeo:is a tool", "--plain")
        self.assertEqual(self.read_store()["p"], "eyeo::eyeo:is a tool")
        e = self.okj("ls", "house")["entries"][0]
        self.assertEqual((e["type"], e["hidden"]), ("string", False))
        self.assertEqual(self.okj("show", "house", "p"), "eyeo:is a tool")
        self.assertEqual(self.okj("show", "house", "p", "--values", "raw"), "eyeo::eyeo:is a tool")
        self.assertEqual(self.okj("show", "house", "p", "--values", "reveal"), "eyeo:is a tool")
        self.assertEqual(self.ok("reveal", "house", "p").stdout, "eyeo:is a tool\n")
        self.assertEqual(eyeo.open("house").get("p"), "eyeo:is a tool")
        # exactly one prefix is removed
        self.ok("set", "house", "q", "eyeo::double", "--plain")
        self.assertEqual(self.read_store()["q"], "eyeo::eyeo::double")
        self.assertEqual(self.okj("show", "house", "q"), "eyeo::double")
        # a secret that starts with eyeo: is hidden normally and comes back whole
        self.ok("set", "house", "h", "eyeo:v1:looks:like:a-value")
        self.assertEqual(self.ok("reveal", "house", "h").stdout, "eyeo:v1:looks:like:a-value\n")
        # escaping reaches into plain containers; import --plain too
        self.ok("set", "house", "c", '{"x":"eyeo:in","y":["eyeo:l"]}', "--json", "--plain")
        self.assertEqual(self.read_store()["c"], {"x": "eyeo::eyeo:in", "y": ["eyeo::eyeo:l"]})
        self.ok("import", "house", "i", "--stdin", "--plain", stdin='{"x":"eyeo:in"}')
        self.assertEqual(self.read_store()["i"], {"x": "eyeo::eyeo:in"})
        self.assertEqual(self.okj("show", "house", "c"), {"x": "eyeo:in", "y": ["eyeo:l"]})

    def test_masked_token_is_rejected_on_set_and_import(self):
        self.fresh()
        self.fails(2, "usage", "set", "house", "a", "eyeo:hidden")
        self.fails(2, "usage", "set", "house", "a", "eyeo:hidden", "--plain")
        self.fails(2, "usage", "set", "house", "a", '{"b":["eyeo:hidden"]}', "--json")
        self.fails(2, "usage", "import", "house", "a", "--stdin", stdin='{"b":"eyeo:hidden"}')
        self.fails(2, "usage", "import", "house", "a", "--stdin", "--plain", stdin='"eyeo:hidden"')
        self.fails(2, "usage", "import", "house", "a", "--env", "MASKED_", env={"MASKED_X": "eyeo:hidden"})
        # the feedback loop it exists to stop: masked output piped back in
        self.ok("set", "house", "s", SECRET)
        masked = self.ok("show", "house").stdout
        self.fails(2, "usage", "import", "house", "copy", "--stdin", stdin=masked)
        with self.assertRaises(eyeo.EyeoError) as cm:
            eyeo.open("house").set("a", "eyeo:hidden")
        self.assertEqual(cm.exception.exit, 2)

    def test_typed_values_survive_hide_and_reveal(self):
        self.fresh()
        cases = {"int": "42", "float": "-1.5e3", "true": "true", "false": "false", "null": "null",
                 "arr": '[1,"two",null,{"k":[true]}]', "obj": '{"a":{"b":"c"},"n":0}', "str": '"json string"',
                 "empty": '""', "uni": '"p\u00e4ss \U0001F511"'}
        for name, text in cases.items():
            self.ok("set", "house", name, "--json", "--", text)     # "--" so -1.5e3 is not read as an option
            self.assertEqual(self.okj("ls", "house", name)["entries"][0]["type"], "hidden")
            self.assertEqual(self.okj("show", "house", name, "--values", "reveal"), json.loads(text), name)
            if not isinstance(json.loads(text), str):         # reveal prints non-strings as a JSON document
                self.assertEqual(json.loads(self.ok("reveal", "house", name).stdout), json.loads(text), name)
        # plain --json keeps type and is readable
        self.ok("set", "house", "pn", "7", "--json", "--plain")
        self.assertEqual(self.read_store()["pn"], 7)
        # without --json a number-looking string stays a string
        self.ok("set", "house", "s", "123")
        self.assertEqual(self.okj("show", "house", "s", "--values", "reveal"), "123")

    def test_ciphertext_is_bound_to_header_not_path(self):
        self.fresh()
        self.ok("set", "house", "a", SECRET)
        stored = self.read_store()["a"]
        self.write_store(self.store_file(), {"moved": {"deep": stored}})
        self.assertEqual(self.ok("reveal", "house", "moved.deep").stdout, SECRET + "\n")
        raw = b64u_decode(stored[len("eyeo:"):])
        self.assertEqual((raw[0], raw[1], raw[2:7]), (1, 5, b"house"))      # version, keyid_length, keyid
        self.assertNotIn("=", stored)
        self.assertRegex(stored, r"^eyeo:[A-Za-z0-9_-]+$")

    def test_header_is_authenticated(self):
        """Re-encode a value under another keyid whose key file has the SAME key bytes: must not decrypt."""
        self.fresh()
        self.ok("set", "house", "a", SECRET)
        kdoc = json.loads((self.keys / "house.key").read_text())
        for other in ("hause", "horse-and-cart"):
            self.keys.mkdir(parents=True, exist_ok=True)
            kf = self.keys / f"{other}.key"
            kf.write_text(json.dumps({**kdoc, "id": other}))
            os.chmod(kf, 0o600)
        stored = self.read_store()["a"]
        raw = b64u_decode(stored[5:])
        body = raw[2 + raw[1]:]                                     # nonce || ciphertext || tag
        self.assertEqual(self.ok("reveal", "house", "a").stdout, SECRET + "\n")
        for other in (b"hause", b"horse-and-cart"):
            forged = "eyeo:" + b64u(bytes([1, len(other)]) + other + body)
            self.write_store(self.store_file(), {"a": forged})
            self.assertEqual(self.okj("ls", "house")["entries"][0]["keyid"], other.decode())
            err = self.fails(4, "crypto", "reveal", "house", "a")
            self.assertIn("decryption failed", err["message"])
            self.assertNotIn(SECRET, err["message"])
        # the version byte is covered too: a value with another version is unreadable, not "decrypted anyway"
        self.write_store(self.store_file(), {"a": "eyeo:" + b64u(bytes([2]) + raw[1:])})
        self.fails(4, "crypto", "reveal", "house", "a")



# ---------------------------------------------------------------------------------------
class TestKeys(Base):
    def test_rule1_explicit_key(self):
        self.keygen("alpha")
        self.keygen("beta")
        r = self.okj("set", "demo", "a", "x", "--key", "alpha")
        self.assertEqual(r["keyid"], "alpha")
        r = self.okj("set", "demo", "b", "y", "--key", "alpha")
        self.assertEqual(r["keyid"], "alpha")
        self.fails(3, "not_found", "set", "demo", "c", "z", "--key", "nokey")
        self.fails(2, "usage", "set", "demo", "c", "z", "--key", "Bad Id")

    def test_rule2_store_already_uses_one_key(self):
        self.keygen("alpha")
        self.keygen("demo")                      # a key named like the store also exists: rule 2 wins
        self.ok("set", "demo", "a", "x", "--key", "alpha")
        r = self.okj("set", "demo", "b", "y")
        self.assertEqual(r["keyid"], "alpha")
        r = self.okj("hide", "demo")             # nothing to hide, but no error either
        self.assertEqual(r["hidden_count"], 0)

    def test_two_keyids_in_one_store(self):
        self.keygen("alpha")
        self.keygen("beta")
        self.ok("set", "demo", "a", "one", "--key", "alpha")
        self.ok("set", "demo", "b", "two", "--key", "beta")
        err = self.fails(2, "usage", "set", "demo", "c", "three")
        self.assertIn("--key required", err["message"])
        self.assertEqual(self.okj("set", "demo", "c", "three", "--key", "beta")["keyid"], "beta")
        self.assertEqual(self.okj("show", "demo", "--values", "reveal"), {"a": "one", "b": "two", "c": "three"})
        ents = {e["key"]: e["keyid"] for e in self.okj("ls", "demo")["entries"]}
        self.assertEqual(ents, {"a": "alpha", "b": "beta", "c": "beta"})
        rep = self.okj("doctor", "demo")
        self.assertEqual([k["keyid"] for k in rep["keys"]], ["alpha", "beta"])
        self.assertEqual(rep["hidden"]["verified"], 3)

    def test_rule3_key_named_like_the_store(self):
        self.keygen("demo")
        r = self.okj("set", "demo", "a", "x")
        self.assertEqual(r["keyid"], "demo")

    def test_rule4_nothing_to_use(self):
        err = self.fails(3, "not_found", "set", "demo", "a", "x")
        self.assertIn("eyeo keygen", err["message"])
        self.assertFalse(self.store_file("demo").exists(), "a failed write must not leave a store behind")

    def test_missing_key_on_read(self):
        self.keygen("demo")
        self.ok("set", "demo", "a", SECRET)
        (self.keys / "demo.key").unlink()
        err = self.fails(3, "not_found", "reveal", "demo", "a")
        self.assertIn("demo", err["message"])
        self.fails(3, "not_found", "set", "demo", "b", "x")   # key id known from the store, key gone

    def test_key_path_env_first_hit_wins_and_replaces_defaults(self):
        d1, d2 = self.root / "k1", self.root / "k2"
        self.okj("keygen", "ids", "--dir", str(d1), "--unprotected")
        self.okj("keygen", "ids", "--dir", str(d2), "--unprotected")
        env = {"EYEO_KEY_PATH": f"{d1}{SEP}{d2}"}
        self.ok("set", "demo", "a", SECRET, "--key", "ids", env=env)
        self.assertEqual(self.ok("reveal", "demo", "a", env=env).stdout, SECRET + "\n")
        self.fails(4, "crypto", "reveal", "demo", "a", env={"EYEO_KEY_PATH": f"{d2}{SEP}{d1}"})
        # with EYEO_KEY_PATH set, ~/.config/eyeo/keys is not searched
        self.keygen("elsewhere")
        self.fails(3, "not_found", "set", "demo", "b", "x", "--key", "elsewhere", env=env)
        self.fails(2, "usage", "reveal", "demo", "a", env={"EYEO_KEY_PATH": f"{d1}{SEP}{SEP}{d2}"})

    def test_default_lookup_home_keys_then_store_directory(self):
        # a key beside the store is found when ~/.config/eyeo/keys has none
        d = self.root / "proj"
        self.okj("keygen", "beside", "--dir", str(d), "--unprotected")
        s = d / "s.json"
        self.ok("set", str(s), "a", SECRET, "--key", "beside")
        self.assertEqual(self.ok("reveal", str(s), "a").stdout, SECRET + "\n")
        # ~/.config/eyeo/keys comes first
        self.keygen("beside")
        self.fails(4, "crypto", "reveal", str(s), "a")

    @posix_modes
    def test_key_file_permissions_warn_on_every_use(self):
        self.keygen("demo")
        self.ok("set", "demo", "a", SECRET)
        os.chmod(self.keys / "demo.key", 0o644)
        for args in (("reveal", "demo", "a"), ("doctor", "demo"), ("show", "demo", "--values", "reveal")):
            r = self.ok(*args)
            self.assertIn("warning", r.stderr, args)
            self.assertIn("0644", r.stderr)
            self.assertTrue(all(ln.startswith("eyeo: ") for ln in r.stderr.splitlines()), r.stderr)

    def test_key_file_validation(self):
        self.keygen("demo")
        self.ok("set", "demo", "a", SECRET)
        kf = self.keys / "demo.key"
        good = json.loads(kf.read_text())
        for patch in ({"algo": "rot13"}, {"key": "!!!"}, {"key": base64.b64encode(b"short").decode()}, {"id": "x"}):
            kf.write_text(json.dumps({**good, **patch}))
            os.chmod(kf, 0o600)
            self.fails(4, "crypto", "reveal", "demo", "a")
        kf.write_text("not json")
        self.fails(4, "crypto", "reveal", "demo", "a")


# ---------------------------------------------------------------------------------------
class TestStores(Base):
    def test_bare_name_and_dot_json(self):
        self.write_store(self.cfg / "plain.json", {"v": 1})
        self.write_store(self.cfg / "noext", {"v": 2})
        self.assertEqual(self.okj("show", "plain"), {"v": 1})
        self.assertEqual(self.okj("show", "plain.json"), {"v": 1})
        self.assertEqual(self.okj("show", "noext"), {"v": 2})     # DIR/N is tried before DIR/N.json

    def test_cwd_is_not_searched(self):
        self.write_store(self.work / "local.json", {"v": 1})
        self.fails(3, "not_found", "show", "local")
        self.fails(3, "not_found", "show", "local.json")
        self.assertEqual(self.okj("show", "./local.json"), {"v": 1})
        self.assertEqual(self.okj("show", str(self.work / "local.json")), {"v": 1})

    def test_eyeo_path_order_and_creation_target(self):
        a, b = self.root / "a", self.root / "b"
        self.write_store(a / "x.json", {"from": "a"})
        self.write_store(b / "x.json", {"from": "b"})
        self.write_store(b / "only-b.json", {"from": "b"})
        env = {"EYEO_PATH": f"{a}{SEP}{b}"}
        self.assertEqual(self.okj("show", "x", env=env), {"from": "a"})
        self.assertEqual(self.okj("show", "only-b", env=env), {"from": "b"})
        self.assertEqual(self.okj("ls", env=env)["stores"],
                         [{"name": "only-b", "file": str(b / "only-b.json")}, {"name": "x", "file": str(a / "x.json")}])
        # ~/.config/eyeo is not searched when EYEO_PATH is set
        self.write_store(self.cfg / "home.json", {})
        self.fails(3, "not_found", "show", "home", env=env)
        # a new store lands in the FIRST directory, 0600
        self.ok("set", "fresh", "k", "v", "--plain", env=env)
        self.assertTrue((a / "fresh.json").exists())
        self.assert_mode((a / "fresh.json"), 0o600)
        self.fails(2, "usage", "show", "x", env={"EYEO_PATH": f"{a}{SEP}"})

    def test_new_bare_store_creates_dir_and_is_0600(self):
        self.assertFalse(self.cfg.exists())
        self.ok("set", "brand-new", "k", "v", "--plain")
        f = self.cfg / "brand-new.json"
        self.assert_mode(f, 0o600)
        self.assertEqual(json.loads(f.read_text()), {"k": "v"})
        self.ok("set", "named.json", "k", "v", "--plain")
        self.assertTrue((self.cfg / "named.json").exists())

    def test_path_with_slash_is_exact(self):
        p = self.root / "sub" / "exact"
        self.write_store(p, {"v": 1})
        self.assertEqual(self.okj("show", str(p)), {"v": 1})
        self.assertEqual(self.okj("show", str(p))["v"], 1)
        self.fails(3, "not_found", "show", str(p) + ".json")
        # a new store at an explicit path needs its directory
        self.ok("set", str(self.root / "sub" / "new.json"), "k", "v", "--plain")
        self.fails(3, "not_found", "set", str(self.root / "nodir" / "new.json"), "k", "v", "--plain")

    @needs_symlink
    def test_link_and_write_through_symlink(self):
        target = self.write_store(self.root / "app" / "config.json", {"keep": "me"}, mode=0o644)
        self.ok("link", "myapp", str(target))
        link = self.cfg / "myapp.json"
        self.assert_link(link, target)
        self.keygen("myapp")
        self.ok("set", "myapp", "k", SECRET)
        self.ok("set", "myapp", "plain", "v", "--plain")
        self.assert_link(link, target, "a symlink must never be replaced by a regular file")
        doc = json.loads(target.read_text())
        self.assertEqual(doc["keep"], "me")
        self.assertTrue(eyeo._is_hidden(doc["k"]))
        self.assert_mode(target, 0o644)
        self.assertTrue((target.parent / ".config.json.lock").exists(), "the lock sits beside the REAL file")
        self.assertFalse((self.cfg / ".myapp.json.lock").exists())
        self.assertEqual(self.ok("reveal", "myapp", "k").stdout, SECRET + "\n")

    def test_write_keeps_mode_and_key_order(self):
        self.fresh()
        p = self.write_store(self.store_file(), {"z": 1, "a": {"y": 1, "b": 2}, "m": [3]}, mode=0o644)
        self.ok("set", "house", "a.c", "x", "--plain")
        self.ok("set", "house", "new", "x")
        self.ok("del", "house", "m")
        self.assert_mode(p, 0o644)
        doc = json.loads(p.read_text())
        self.assertEqual(list(doc), ["z", "a", "new"])
        self.assertEqual(list(doc["a"]), ["y", "b", "c"])
        text = p.read_text()
        self.assertTrue(text.endswith("}\n"))
        self.assertIn('\n  "z": 1,', text)               # indent=2
        os.chmod(p, 0o640)
        self.ok("hide", "house")
        self.assert_mode(p, 0o640)
        # no temp or stray files left behind
        left = [f.name for f in p.parent.iterdir() if f.name != "keys"]
        self.assertEqual(sorted(left), sorted(["house.json", ".house.json.lock"]))

    def test_ls_paths_parse_back(self):
        odd = ["a.b", "x[0]", "q\"uote", "back\\slash", "", "]", "sp ace", "tail\\", "\\\"", "plain", "\u00e9"]
        doc = {k: {"inner.key": [k, {"": f"leaf of {k}"}]} for k in odd}
        self.write_store(self.store_file(), doc)
        entries = self.okj("ls", "house", "--depth", "0")["entries"]
        self.assertEqual(len(entries), len(odd) * 5)
        for e in entries:
            got = self.okj("get", "house", e["path"])                # ls path -> get works
            node = doc
            for t in eyeo.parse_path(e["path"]):
                node = node[t]
            self.assertEqual(got, node, e["path"])
            self.assertEqual(self.okj("ls", "house", e["path"])["path"], e["path"])
        # and writing through such a path lands on the right key
        self.store_file().unlink()
        for k in odd:
            self.ok("set", "house", eyeo.fmt_path([k, "v"]), k + "!", "--plain")
        self.assertEqual({k: k + "!" for k in odd}, {k: v["v"] for k, v in self.read_store().items()})

    def test_non_ascii_survives_writes(self):
        self.fresh()
        self.ok("set", "house", "k\u00e9y", "v\u00e4lue \U0001F511", "--plain")
        self.assertIn("v\u00e4lue \U0001F511", self.store_file().read_text(encoding="utf-8"))
        self.assertEqual(self.okj("show", "house", '"k\u00e9y"'), "v\u00e4lue \U0001F511")


class TestPaths(unittest.TestCase):
    def test_parse_path(self):
        p = eyeo.parse_path
        self.assertEqual(p("a"), ["a"])
        self.assertEqual(p("a.b[2].c"), ["a", "b", 2, "c"])
        self.assertEqual(p('a."b.c"'), ["a", "b.c"])
        self.assertEqual(p("[0]"), [0])
        self.assertEqual(p("[0].x[1][2]"), [0, "x", 1, 2])
        self.assertEqual(p("a[-1]"), ["a", -1])
        self.assertEqual(p('"has.dot"'), ["has.dot"])
        self.assertEqual(p("a.[0]"), ["a", 0])
        self.assertEqual(p("", allow_empty=True), [])
        self.assertEqual(p(r'a."q\"x"'), ["a", 'q"x'])
        self.assertEqual(p(r'"b\\s"'), ["b\\s"])
        self.assertEqual(p('a.""'), ["a", ""])
        self.assertEqual(p('""[0]'), ["", 0])
        for bad in ("", ".a", "a.", "a..b", "a[", "a[x]", "a[0]b", 'a."b', "[]", r'a."x\y"', 'a."x\\'):
            with self.assertRaises(eyeo.EyeoError, msg=bad) as cm:
                p(bad)
            self.assertEqual(cm.exception.exit, 2)

    def test_fmt_path_roundtrip(self):
        for toks in (["a", "b", 2, "c"], ["has.dot", 0], [0, "x"], ["sp ace", "k"]):
            self.assertEqual(eyeo.parse_path(eyeo.fmt_path(toks)), toks)


# ---------------------------------------------------------------------------------------
class TestConcurrency(Base):
    def test_parallel_sets_lose_nothing(self):
        self.fresh()
        n = 16
        procs = [subprocess.Popen([sys.executable, EYEO, "set", "house", f"k{i}", f"v{i}"] + (["--plain"] if i % 2 else []),
                                  cwd=str(self.work), env=self._env(None), stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True) for i in range(n)]
        outs = [p.communicate() for p in procs]
        self.assertEqual([p.returncode for p in procs], [0] * n, outs)
        doc = self.read_store()
        self.assertEqual(sorted(doc), sorted(f"k{i}" for i in range(n)))
        for i in range(n):
            self.assertEqual(self.okj("show", "house", f"k{i}", "--values", "reveal"), f"v{i}")

    def test_racing_keygens_one_winner(self):
        n = 8
        procs = [subprocess.Popen([sys.executable, EYEO, "keygen", "race", "--unprotected"], cwd=str(self.work), env=self._env(None),
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for _ in range(n)]
        outs = [p.communicate() for p in procs]
        codes = sorted(p.returncode for p in procs)
        self.assertEqual(codes, [0] + [5] * (n - 1), outs)
        kf = self.keys / "race.key"
        self.assertEqual(json.loads(kf.read_text())["id"], "race")
        self.assertEqual([f.name for f in self.keys.iterdir()], ["race.key"], "no temp files left behind")


# ---------------------------------------------------------------------------------------
@needs_sh
class TestExec(Base):
    def setUp(self):
        super().setUp()
        self.fresh()
        self.ok("set", "house", "ha.password", SECRET)
        self.ok("set", "house", "cfg", '{"a":"b","n":[1,2]}', "--json")
        self.ok("set", "house", "short", "ab")
        self.ok("set", "house", "open", "plain-value-1234", "--plain")

    def sh(self, script, *envs, extra=(), stdin=None):
        return self.run_eyeo("exec", "house", *[x for e in envs for x in ("--env", e)], *extra, "--", "sh", "-c",
                             script, stdin=stdin)

    def test_env_injection(self):
        r = self.sh('echo "${#PW}"', "PW=ha.password")
        self.assertEqual((r.returncode, r.stdout), (0, f"{len(SECRET)}\n"))
        r = self.sh('echo "$PW"', "PW=ha.password", extra=["--no-mask"])
        self.assertEqual(r.stdout, SECRET + "\n")
        r = self.sh('echo "$CFG"', "CFG=cfg", extra=["--no-mask"])                 # non-strings: compact JSON
        self.assertEqual(r.stdout, '{"a":"b","n":[1,2]}\n')
        r = self.sh('echo "$A:$B"', "A=ha.password", "B=open", extra=["--no-mask"])  # several; plain values too
        self.assertEqual(r.stdout, f"{SECRET}:plain-value-1234\n")
        r = self.run_eyeo("exec", "house", "--env", "HOMEVAR=open", "--no-mask", "--", "sh", "-c", 'echo "$HOME"')
        self.assertEqual(r.stdout.strip(), str(self.home), "the rest of the environment is inherited")
        self.fails(2, "usage", "exec", "house", "--env", "NOEQUALS", "--", "true")
        self.fails(2, "usage", "exec", "house", "--env", "A=open", "--env", "A=open", "--", "true")
        self.fails(2, "usage", "exec", "house", "--", "true")                         # needs an --env
        self.fails(3, "not_found", "exec", "house", "--env", "A=nope", "--", "true")

    def test_exit_code_passes_through(self):
        for code in (0, 1, 7, 42):
            self.assertEqual(self.sh(f"exit {code}", "PW=ha.password").returncode, code)
        self.assertEqual(self.sh("kill -9 $$", "PW=ha.password").returncode, 128 + 9)
        self.assertEqual(self.sh("exit 7", "PW=ha.password", extra=["--no-mask"]).returncode, 7)

    def test_masking_on_stdout_and_stderr(self):
        r = self.sh('echo "key=$PW"; echo "err=$PW" >&2; echo "twice $PW $PW"', "PW=ha.password")
        self.assertEqual(r.stdout, "key=[hidden:ha.password]\ntwice [hidden:ha.password] [hidden:ha.password]\n")
        self.assertEqual(r.stderr, "err=[hidden:ha.password]\n")
        self.assertNotIn(SECRET, r.stdout + r.stderr)
        r = self.sh('echo "$PW" >&2', "PW=ha.password", extra=["--no-mask"])
        self.assertEqual(r.stderr, SECRET + "\n")

    def test_masking_rules(self):
        r = self.sh('echo "$S"', "S=short")                  # shorter than 3: not masked
        self.assertEqual(r.stdout, "ab\n")
        self.ok("set", "house", "three", "abc")
        self.assertEqual(self.sh('echo "$S"', "S=three").stdout, "[hidden:three]\n")   # length 3 is masked
        r = self.sh('printf "no newline at end %s" "$PW"', "PW=ha.password")
        self.assertEqual(r.stdout, "no newline at end [hidden:ha.password]")
        r = self.sh('echo "$CFG"', "CFG=cfg")
        self.assertEqual(r.stdout, "[hidden:cfg]\n")
        # longest value first
        self.ok("set", "house", "p1", "abcd")
        self.ok("set", "house", "p2", "abcdef")
        r = self.sh('echo abcdef abcd', "A=p1", "B=p2")
        self.assertEqual(r.stdout, "[hidden:p2] [hidden:p1]\n")

    def test_stdin_is_inherited(self):
        r = self.run_eyeo("exec", "house", "--env", "PW=ha.password", "--", "cat", stdin="hello from stdin\n")
        self.assertEqual(r.stdout, "hello from stdin\n")

    def test_format_flag_after_verb_does_not_eat_the_command(self):
        r = self.run_eyeo("exec", "house", "--env", "PW=open", "--", "echo", "--format", "yaml")
        self.assertEqual(r.stdout, "--format yaml\n")

    def test_exec_prints_nothing_of_its_own(self):
        r = self.sh("true", "PW=ha.password")
        self.assertEqual((r.stdout, r.stderr), ("", ""))


# ---------------------------------------------------------------------------------------
class TestMask(Base):
    def setUp(self):
        super().setUp()
        self.fresh()

    def mask(self, text, *args, stdin_bytes=None):
        return self.run_eyeo("mask", "house", *args, stdin=text)

    def test_basic_and_longest_first(self):
        self.ok("set", "house", "short", "pass1")
        self.ok("set", "house", "long", "pass1word")
        r = self.mask("a pass1word and pass1 end\n")
        self.assertEqual(r.stdout, "a [hidden:long] and [hidden:short] end\n")
        self.assertEqual(r.stderr, NOTICE)

    def test_token_min_len_and_ignore_case(self):
        self.ok("set", "house", "k", SECRET)
        self.ok("set", "house", "tiny", "ab")
        r = self.mask(f"x {SECRET} ab y\n")
        self.assertEqual(r.stdout, "x [hidden:k] ab y\n")
        self.assertIn("1 hidden value(s) shorter than --min-len 3", r.stderr)
        self.assertEqual(self.mask(f"x {SECRET} y\n", "--token", "***").stdout, "x *** y\n")
        self.assertEqual(self.mask("ab AB\n", "--min-len", "2").stdout, "[hidden:tiny] AB\n")
        self.assertEqual(self.mask("ab AB\n", "--min-len", "2", "-i").stdout, "[hidden:tiny] [hidden:tiny]\n")
        self.assertEqual(self.mask(SECRET.upper() + "\n", "-i").stdout, "[hidden:k]\n")
        self.assertEqual(self.mask(SECRET.upper() + "\n").stdout, SECRET.upper() + "\n")
        self.fails(2, "usage", "mask", "house", "--min-len", "0", stdin="x")

    def test_path_scope_and_containers(self):
        self.ok("set", "house", "a.one", "first-secret")
        self.ok("set", "house", "b.two", "second-secret")
        self.ok("set", "house", "obj", '{"x":"inside-obj","n":12345,"l":["in-list"]}', "--json")
        self.ok("set", "house", "num", "987654", "--json")
        text = "first-secret second-secret inside-obj in-list 12345 987654\n"
        self.assertEqual(self.mask(text, "a").stdout,
                         "[hidden:a.one] second-secret inside-obj in-list 12345 987654\n")
        r = self.mask(text).stdout
        self.assertIn("[hidden:obj] [hidden:obj]", r)                       # string leaves; label = the hidden value
        self.assertIn("12345 987654", r)                                    # non-string leaves are not used
        self.assertNotIn("first-secret", r)
        self.assertEqual(self.mask("plain text\n", "a").stdout, "plain text\n")

    def test_multi_line_value(self):
        self.ok("set", "house", "ml", "line1\nline2")
        self.assertEqual(self.mask("before line1\nline2 after\n").stdout, "before [hidden:ml] after\n")

    def test_non_utf8_bytes_pass_through(self):
        self.ok("set", "house", "k", SECRET)
        raw = b"\xff\xfe start " + SECRET.encode() + b" \x80\x81 end\n\xc3\x28 last"
        r = self.run_bytes("mask", "house", stdin=raw)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, b"\xff\xfe start [hidden:k] \x80\x81 end\n\xc3\x28 last")

    def test_errors_and_nothing_hidden(self):
        self.ok("set", "house", "p", "plain", "--plain")
        self.assertEqual(self.mask("anything\n").stdout, "anything\n")      # no hidden values: unchanged
        self.ok("set", "house", "k", SECRET)
        (self.keys / "house.key").unlink()
        self.fails(3, "not_found", "mask", "house", stdin="x")


# ---------------------------------------------------------------------------------------
class TestFormats(Base):
    def test_json_is_one_document_and_format_position(self):
        self.fresh()
        self.ok("set", "house", "a", "v", "--plain")
        r = self.ok("show", "house")
        self.assertEqual(r.stdout.count("\n"), 1)
        self.assertEqual(json.loads(r.stdout), {"a": "v"})
        self.assertEqual(self.ok("--format", "json", "show", "house").stdout, r.stdout)
        self.assertEqual(self.ok("show", "house", "--format", "json").stdout, r.stdout)   # also after the verb
        self.assertEqual(self.ok("show", "house", env={"EYEO_FORMAT": "json"}).stdout, r.stdout)

    def test_text_format(self):
        self.fresh()
        self.ok("set", "house", "a.b", "v", "--plain")
        self.ok("set", "house", "a.s", SECRET)
        t = self.ok("--format", "text", "show", "house").stdout
        self.assertEqual(t, "a:\n  b: v\n  s: eyeo:hidden\n")
        self.assertEqual(self.ok("show", "house", env={"EYEO_FORMAT": "text"}).stdout, t)
        self.assertEqual(self.ok("--format", "json", "show", "house", env={"EYEO_FORMAT": "text"}).stdout,
                         '{"a": {"b": "v", "s": "eyeo:hidden"}}\n')
        e = self.run_eyeo("--format", "text", "show", "ghost")
        self.assertEqual(e.returncode, 3)
        self.assertEqual(e.stdout, "")
        self.assertTrue(e.stderr.startswith("eyeo: not_found: "))

    @unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
    def test_yaml_format(self):
        self.fresh()
        self.ok("set", "house", "a.b", "v", "--plain")
        self.ok("set", "house", "a.s", SECRET)
        out = self.ok("--format", "yaml", "show", "house").stdout
        self.assertEqual(yaml.safe_load(out), {"a": {"b": "v", "s": "eyeo:hidden"}})
        self.assertEqual(yaml.safe_load(self.ok("show", "house", "--format", "yaml").stdout), yaml.safe_load(out))
        self.assertEqual(self.ok("reveal", "house", "a.s", "--format", "yaml").stdout.strip(), SECRET)

    @real_process       # the child gets its own module search path
    def test_yaml_without_pyyaml_fails_loudly(self):
        fake = self.root / "fake"
        fake.mkdir()
        (fake / "yaml.py").write_text("raise ImportError('PyYAML not installed (test double)')\n")
        for args in (("--format", "yaml", "hint"), ("ls", "--format", "yaml")):
            r = self.run_eyeo(*args, env={"PYTHONPATH": str(fake)})
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertEqual(r.stdout, "")
            err = self.error_of(r)
            self.assertEqual(err["code"], "usage")
            self.assertIn("PyYAML", err["message"])
        r = self.run_eyeo("hint", env={"PYTHONPATH": str(fake)})                      # json/text never import it
        self.assertEqual(r.returncode, 0)


# ---------------------------------------------------------------------------------------
class TestLibrary(Base):
    def setUp(self):
        super().setUp()
        self.fresh()
        self.store = eyeo.open("house")

    def test_open_and_stores(self):
        self.assertEqual(self.store.name, "house")
        self.assertEqual(self.store.file, self.cfg / "house.json")
        self.store.set("a", "x", hidden=False)
        self.assertEqual(eyeo.stores(), [{"name": "house", "file": str(self.cfg / "house.json")}])
        self.assertEqual(eyeo.open(str(self.cfg / "house.json")).show(), {"a": "x"})
        with self.assertRaises(eyeo.EyeoError) as cm:
            eyeo.open("nope").show()
        self.assertEqual((cm.exception.code, cm.exception.exit), ("not_found", 3))

    def test_set_get_secret_and_reveal(self):
        self.assertEqual(self.store.set("ha.password", SECRET), "house")
        self.store.set("ha.user", "bob", hidden=False)
        data = self.store.get("ha")
        sec = data["password"]
        self.assertIsInstance(sec, eyeo.Secret)
        self.assertEqual(data["user"], "bob")
        self.assertEqual(sec.reveal(), SECRET)
        self.assertEqual(sec.keyid, "house")
        self.assertEqual(self.store.reveal("ha.password"), SECRET)
        self.assertEqual(self.store.reveal("ha"), {"password": SECRET, "user": "bob"})
        self.assertEqual(self.store.show("ha"), {"password": "eyeo:hidden", "user": "bob"})
        self.assertEqual(self.store.show("ha", values="reveal")["password"], SECRET)
        self.assertTrue(self.store.show("ha", values="raw")["password"].startswith("eyeo:"))
        self.assertEqual(self.store.get("ha.user"), "bob")
        self.assertIsInstance(self.store.get("ha.password"), eyeo.Secret)
        with self.assertRaises(eyeo.EyeoError) as cm:
            self.store.show(values="bogus")
        self.assertEqual(cm.exception.exit, 2)

    def test_secret_never_shows_plaintext(self):
        self.store.set("pw", SECRET)
        sec = self.store.get("pw")
        for text in (str(sec), repr(sec), f"{sec}", f"{sec:>40}", "%s" % sec, "%r" % sec, format(sec, "x"),
                     f"{[sec]}", f"{ {'k': sec} }"):
            self.assertNotIn(SECRET, text)
        self.assertEqual((str(sec), repr(sec), f"{sec}"), ("<eyeo hidden>",) * 3)
        with self.assertRaises(TypeError):
            pickle.dumps(sec)
        with self.assertRaises(TypeError):
            pickle.dumps(sec, protocol=2)
        with self.assertRaises(TypeError):
            json.dumps({"x": sec})
        with self.assertRaises(TypeError):
            json.dumps(self.store.get(""))
        self.assertNotEqual(sec, self.store.get("pw"))          # compares by identity
        self.assertEqual(sec, sec)
        self.assertNotIn(SECRET, repr(self.store.get("")))

    def test_errors_carry_fields_and_never_the_value(self):
        self.store.set("pw", SECRET)
        with self.assertRaises(eyeo.EyeoError) as cm:
            self.store.set("pw", SECRET)
        e = cm.exception
        self.assertEqual((e.code, e.exit), ("blocked", 5))
        self.assertIsInstance(e.message, str)
        self.assertNotIn(SECRET, e.message)
        self.assertEqual(str(e), e.message)
        for code, n in (("internal", 1), ("usage", 2), ("not_found", 3), ("crypto", 4), ("blocked", 5)):
            self.assertEqual(eyeo.EyeoError(code, "m").exit, n)
        with self.assertRaises(ValueError):
            eyeo.EyeoError("nonsense", "m")
        with self.assertRaises(eyeo.EyeoError) as cm:
            eyeo.unseal(bytes(32), eyeo.seal(bytes(range(32)), "house", SECRET))
        self.assertEqual(cm.exception.code, "crypto")
        self.assertIn("InvalidTag", cm.exception.message)       # class name only
        self.assertNotIn(SECRET, cm.exception.message)

    def test_set_delete_hide_returns(self):
        self.store.set("a", "plain", hidden=False)
        self.store.set("b.c", "other", hidden=False)
        self.assertEqual(self.store.hide(), 2)
        self.assertEqual(self.store.hide(), 0)
        self.store.delete("a", force=True)
        with self.assertRaises(eyeo.EyeoError) as cm:
            self.store.delete("b")
        self.assertEqual(cm.exception.exit, 5)
        self.store.set("n", 5, hidden=False)
        self.assertEqual(self.store.hide("n"), 1)
        self.assertEqual(self.store.reveal("n"), 5)
        self.store.set("t", {"k": [1, "two"]})
        self.assertEqual(self.store.reveal("t"), {"k": [1, "two"]})

    def test_mask_match_modes(self):
        """exact (default) replaces a value only where no word character touches it; substr anywhere."""
        self.ok("set", "house", "p.first", "Ann")
        self.ok("set", "house", "p.last", "Smith")
        self.ok("set", "house", "p.acc", "José")
        self.ok("set", "house", "p.odd", "p@ss!")
        text = "Annual report: Ann Smith, Smithsonian; (Ann) Ann. xAnn Ann2 Ann_ José Joséphine p@ss! p@ss!x\n"
        exact = self.ok("mask", "house", "--token", "#", stdin=text).stdout
        self.assertEqual(exact, "Annual report: # #, Smithsonian; (#) #. xAnn Ann2 Ann_ # Joséphine # p@ss!x\n")
        self.assertEqual(self.ok("mask", "house", "--token", "#", "--match", "exact", stdin=text).stdout, exact)
        substr = self.ok("mask", "house", "--token", "#", "--match", "substr", stdin=text).stdout
        self.assertEqual(substr, "#ual report: # #, #sonian; (#) #. x# #2 #_ # #phine # #x\n")
        self.assertEqual(self.ok("mask", "house", "--token", "#", "-i", stdin="ANN SMITH, ANNUAL\n").stdout, "# #, ANNUAL\n")
        self.fails(2, "usage", "mask", "house", "--match", "regex", stdin="x")
        self.assertIn("not a scrubber for free text", self.run_eyeo("mask", "--help").stdout)
        self.fails(2, "usage", "mask", "house", "--match", "", stdin="x")
        st = eyeo.open("house")
        self.assertEqual(st.mask("Annual Ann", token="#"), "Annual #")
        self.assertEqual(st.mask("Annual Ann", token="#", match="substr"), "#ual #")
        with self.assertRaises(eyeo.EyeoError) as cm:
            st.mask("x", match="word")
        self.assertEqual(cm.exception.exit, 2)

    def test_bad_match_mode_is_usage_before_any_store_or_key_is_touched(self):
        """An unsupported mode must be exit 2 even when the store is missing or unreadable."""
        for mode in ("regex", "", "EXACT"):
            self.fails(2, "usage", "mask", "ghost", "--match", mode, stdin="x")          # no such store
            self.fails(2, "usage", "mask", "./nowhere/x.json", "--match", mode, stdin="x")
            with self.assertRaises(eyeo.EyeoError) as cm:
                eyeo.open("ghost").mask("text", match=mode)
            self.assertEqual(cm.exception.exit, 2)
        self.store.set("one", SECRET)
        keyfile = self.home / ".config" / "eyeo" / "keys" / "house.key"
        saved = keyfile.read_bytes()
        try:
            keyfile.unlink()                                                             # store there, key gone
            self.fails(2, "usage", "mask", "house", "--match", "regex", stdin="x")
            with self.assertRaises(eyeo.EyeoError) as cm:
                self.store.mask("text", match="regex")
            self.assertEqual(cm.exception.exit, 2)
            self.fails(3, "not_found", "mask", "house", stdin="x")                       # a valid mode still reports the real problem
            cfg = self.home / ".config" / "eyeo" / "house.json"
            good = cfg.read_text()
            cfg.write_text("{ this is not json")                                         # store unreadable
            self.fails(2, "usage", "mask", "house", "--match", "regex", stdin="x")
            cfg.write_text(good)
        finally:
            keyfile.write_bytes(saved)
            os.chmod(keyfile, 0o600)
        self.fails(3, "not_found", "mask", "ghost", "--match", "exact", stdin="x")

    def test_exec_masks_injected_values_as_substrings(self):
        self.ok("set", "house", "tok", "Ann")
        r = self.run_eyeo("exec", "house", "--env", "T=tok", "--", *child("put('x' + os.environ['T'] + 'y Annual\\n')"))
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "x[hidden:tok]y [hidden:tok]ual\n")
        self.assertIn("substring", " ".join(self.run_eyeo("exec", "--help").stdout.split()))

    def test_mask_and_ls_and_doctor(self):
        self.store.set("one", SECRET)
        self.store.set("two", "other-secret")
        self.assertEqual(self.store.mask(f"{SECRET} / other-secret / {SECRET.upper()}"),
                         "[hidden:one] / [hidden:two] / " + SECRET.upper())
        self.assertEqual(self.store.mask(f"{SECRET.upper()}", ignore_case=True, token="X"), "X")
        self.assertEqual(self.store.mask(f"{SECRET} other-secret", path="two"), f"{SECRET} [hidden:two]")
        self.assertEqual([e["path"] for e in self.store.ls()], ["one", "two"])
        rep = self.store.doctor()
        self.assertEqual(rep["hidden"]["verified"], 2)
        self.assertNotIn(SECRET, json.dumps(rep))

    @posix_modes
    def test_ownership_failure_is_blocked_and_leaves_the_file_alone(self):
        self.store.set("a", "one", hidden=False)
        before = self.store.file.read_bytes()
        with mock.patch("os.fchown", side_effect=PermissionError(1, "Operation not permitted")):
            for op in (lambda: self.store.set("b", "two", hidden=False), lambda: self.store.set("c", SECRET),
                       lambda: self.store.delete("a"), lambda: self.store.hide()):
                with self.assertRaises(eyeo.EyeoError) as cm:
                    op()
                self.assertEqual((cm.exception.code, cm.exception.exit), ("blocked", 5))
                self.assertIn("untouched", cm.exception.message)
        self.assertEqual(self.store.file.read_bytes(), before, "original file must be byte-identical")
        self.assertEqual(sorted(f.name for f in self.store.file.parent.iterdir() if f.name != "keys"),
                         [".house.json.lock", "house.json"], "no temp file left behind")
        self.store.set("b", "two", hidden=False)                    # and it works again afterwards
        self.assertEqual(self.store.show("b"), "two")

    def test_no_cached_document(self):
        self.store.set("a", "1", hidden=False)
        doc = json.loads(self.store.file.read_text())
        doc["a"] = "changed behind its back"
        self.store.file.write_text(json.dumps(doc))
        self.assertEqual(self.store.show("a"), "changed behind its back")

    def test_low_level_seal_unseal_parse(self):
        k = bytes(range(32))
        s = eyeo.seal(k, "house", {"a": [1, None]})
        self.assertEqual(eyeo.unseal(k, s), {"a": [1, None]})
        version, keyid, nonce, ct = eyeo.parse(s)
        self.assertEqual((version, keyid, len(nonce)), (1, "house", 12))
        self.assertGreaterEqual(len(ct), 16)
        self.assertNotEqual(eyeo.seal(k, "house", "x"), eyeo.seal(k, "house", "x"), "fresh nonce every time")
        n = bytes(12)
        self.assertEqual(eyeo.seal(k, "house", "x", nonce=n), eyeo.seal(k, "house", "x", nonce=n))
        for bad in (lambda: eyeo.seal(b"short", "house", "x"), lambda: eyeo.seal(k, "House", "x"),
                    lambda: eyeo.seal(k, "house", "x", nonce=b"1"), lambda: eyeo.seal(k, "house", float("nan"))):
            with self.assertRaises(eyeo.EyeoError):
                bad()
        with self.assertRaises(eyeo.EyeoError):
            eyeo.parse("not an eyeo value")


class TestImport(unittest.TestCase):
    def test_import_has_no_side_effects(self):
        with tempfile.TemporaryDirectory() as home:
            r = subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, %r); import eyeo" % str(HERE)],
                               capture_output=True, text=True, cwd=home,
                               env=base_env(home))
            self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "", ""))
            self.assertEqual(os.listdir(home), [])

    def test_no_assert_in_the_module(self):
        import ast
        tree = ast.parse((HERE / "eyeo.py").read_text())
        self.assertEqual([n.lineno for n in ast.walk(tree) if isinstance(n, ast.Assert)], [])


# ---------------------------------------------------------------------------------------
class TestVectors(unittest.TestCase):
    """vectors.json checked with a decryption written directly against AESGCM, not eyeo.unseal."""

    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((HERE / "vectors.json").read_text(encoding="utf-8"))

    @staticmethod
    def independent_decrypt(key, stored):
        raw = b64u_decode(stored[len("eyeo:"):])
        version, n = raw[0], raw[1]
        if version != 1:
            raise ValueError("version")
        aad = b"eyeo:" + raw[:2 + n]
        nonce, ct = raw[2 + n:14 + n], raw[14 + n:]
        return json.loads(AESGCM(key).decrypt(nonce, ct, aad).decode("utf-8"))

    def test_valid_cases(self):
        valid = self.doc["valid"]
        self.assertGreaterEqual(len(valid), 6)
        kinds = {type(c["value"]).__name__ for c in valid}
        self.assertTrue({"str", "float", "dict"} <= kinds, kinds)
        self.assertIn("", [c["value"] for c in valid])
        self.assertTrue(any(isinstance(c["value"], str) and c["value"].startswith("eyeo:") for c in valid))
        self.assertTrue(any(isinstance(c["value"], str) and not c["value"].isascii() for c in valid))
        for c in valid:
            self.assertEqual(set(c) >= {"key", "keyid", "nonce", "value", "stored"}, True)
            key, nonce = base64.b64decode(c["key"]), base64.b64decode(c["nonce"])
            self.assertEqual((len(key), len(nonce)), (32, 12))
            self.assertEqual(self.independent_decrypt(key, c["stored"]), c["value"], c.get("name"))
            raw = b64u_decode(c["stored"][5:])
            n = len(c["keyid"])
            self.assertEqual((raw[0], raw[1], raw[2:2 + n], raw[2 + n:14 + n]), (1, n, c["keyid"].encode(), nonce))
            self.assertRegex(c["stored"], r"^eyeo:[A-Za-z0-9_-]+$")
            self.assertEqual(eyeo.seal(key, c["keyid"], c["value"], nonce=nonce), c["stored"])
            self.assertEqual(eyeo.unseal(key, c["stored"]), c["value"])

    def test_invalid_cases_are_rejected(self):
        invalid = self.doc["invalid"]
        self.assertGreaterEqual(len(invalid), 9)
        self.assertIn("eyeo:hidden", [c["stored"] for c in invalid])
        for c in invalid:
            self.assertTrue(c["reason"])
            if c.get("needs_key"):
                key = base64.b64decode(c["key"])
                eyeo.parse(c["stored"])                          # structurally fine ...
                with self.assertRaises(Exception, msg=c["reason"]):
                    self.independent_decrypt(key, c["stored"])   # ... but does not authenticate
                with self.assertRaises(eyeo.EyeoError, msg=c["reason"]):
                    eyeo.unseal(key, c["stored"])
            else:
                with self.assertRaises(eyeo.EyeoError, msg=c["reason"]):
                    eyeo.parse(c["stored"])
                with self.assertRaises(eyeo.EyeoError, msg=c["reason"]):
                    eyeo.unseal(bytes(32), c["stored"])
        reasons = " ".join(c["reason"] for c in invalid)
        for word in ("base64url", "padding", "version", "zero", "longer than 32", "remaining", "character",
                     "too short", "header", "masked"):
            self.assertIn(word, reasons, word)


# ---------------------------------------------------------------------------------------
def scrypt_independent(key, keyid, unlock, salt, n, r, p):
    """SPEC 9.3 written against hashlib, not eyeo.derive and not the `cryptography` scrypt."""
    out = hashlib.scrypt(key + unlock.encode("utf-8"), salt=b"eyeo:secret:" + keyid.encode("ascii") + b":" + salt,
                         n=n, r=r, p=p, dklen=64, maxmem=1 << 30)
    return out[:32], out[32:]


class PolicyBase(Base):
    U = {"EYEO_UNLOCK": "ids=" + UNLOCK}

    def key_doc(self, keyid):
        return json.loads((self.keys / f"{keyid}.key").read_text())

    def put_key_doc(self, keyid, doc):
        kf = self.keys / f"{keyid}.key"
        kf.write_text(json.dumps(doc, indent=2) + "\n")
        os.chmod(kf, 0o600)

    def secret_key(self, keyid="ids", unlock=UNLOCK):
        return self.okj("keygen", keyid, env={"EYEO_UNLOCK": f"{keyid}={unlock}"})

    def snapshot(self, name):
        return self.store_file(name).read_bytes()


class TestHarness(PolicyBase):
    """The in-process call (Base._call) and a real child process give the same answer."""

    def both(self, *args, **kw):
        self.process = False
        inside = self.run_eyeo(*args, **kw)
        self.process = True
        child = self.run_eyeo(*args, **kw)
        self.process = False
        self.assertEqual((inside.returncode, inside.stdout, inside.stderr),
                         (child.returncode, child.stdout, child.stderr), args)
        return child

    def test_in_process_and_child_process_agree(self):
        self.keygen()
        self.secret_key()
        self.ok("set", "house", "ha.password", "-", stdin=SECRET + "\n")
        self.ok("set", "house", "ha.username", "bob", "--plain")
        self.ok("set", "ids", "a", SECRET, env=self.U)
        self.write_store(self.work / "local.json", {"n": 1, "s": "plain", "bad": BAD}, mode=0o600)
        calls = [
            ((), {}), (("--help",), {}), (("--version",), {}), (("set", "--help"), {}), (("hint",), {}),
            (("ls",), {}), (("ls", "house"), {}), (("ls", "house", "ha", "--format", "text"), {}),
            (("show", "house"), {}), (("show", "house", "--values", "raw"), {}),
            (("show", "house", "--values", "reveal"), {}), (("get", "house", "ha.username"), {}),
            (("reveal", "house", "ha.password"), {}), (("doctor", "house"), {}), (("policy", "ids"), {}),
            (("show", "./local.json"), {}), (("reveal", "./local.json", "bad"), {}), (("doctor", "./local.json"), {}),
            (("show", "./work/local.json"), {"cwd": self.root}),
            (("reveal", "ids", "a"), {}), (("reveal", "ids", "a"), {"env": self.U}),
            (("reveal", "ids", "a"), {"env": {"EYEO_UNLOCK": "ids=not the string"}}),
            (("mask", "house"), {"stdin": f"x {SECRET} y\nsecond line"}),
            (("show", "house"), {"env": {"EYEO_FORMAT": "text"}}), (("show", "ghost"), {"env": {"EYEO_FORMAT": "text"}}),
            (("ls",), {"env": {"EYEO_FORMAT": "xml"}}), (("bogus-verb",), {}), (("show",), {}),
            (("set", "house", "ha.password", "x"), {}), (("show", "house", "--no-such-option", "x"), {}),
            (("import", "house", "cfg", "--stdin"), {"stdin": "not json"}),
        ]
        codes = set()
        for args, kw in calls:
            codes.add(self.both(*args, **kw).returncode)
        self.assertEqual(codes, {0, 2, 3, 4, 5})
        # a call that changes the store: the same result object both times
        self.both("set", "house", "n", "1", "--json", "--plain", "--force")
        self.assertEqual(self.read_store()["n"], 1)

    def test_a_call_leaves_nothing_behind(self):
        """Environment, working directory, argv and the three streams are the test's own again after a call."""
        before = (dict(os.environ), os.getcwd(), list(sys.argv), sys.stdin, sys.stdout, sys.stderr)
        self.keygen()
        self.ok("set", "house", "a", "-", stdin=SECRET, env={"EYEO_FORMAT": "text", "MARKER_EXAMPLE": "1"}, cwd=self.root)
        self.fails(2, "usage", "bogus-verb")
        self.ok("--help")
        self.assertEqual((dict(os.environ), os.getcwd(), list(sys.argv), sys.stdin, sys.stdout, sys.stderr), before)
        self.assertNotIn("MARKER_EXAMPLE", os.environ)
        self.assertFalse(self.process)


class TestShippedKdf(PolicyBase):
    """The cheap key derivation of this file stays in this file (module docstring)."""

    @shipped_kdf
    def test_the_shipped_numbers(self):
        self.assertEqual(eyeo.SCRYPT_DEFAULT, SHIPPED_KDF)
        self.assertEqual(eyeo.SCRYPT_N, SHIPPED_N_RANGE)
        self.assertEqual(eyeo.SCRYPT_P, (1, 16))
        self.assertLess(FAST_KDF["n"], SHIPPED_N_RANGE[0])
        self.secret_key()       # eyeo.py as it is, started the ordinary way
        rule = self.key_doc("ids")["policy"]["reveal"]
        self.assertEqual({k: rule[k] for k in ("n", "r", "p")}, SHIPPED_KDF)
        doc = self.key_doc("ids")
        for n in (1024, SHIPPED_N_RANGE[0] >> 1, SHIPPED_N_RANGE[1] << 1):
            self.put_key_doc("ids", {**doc, "policy": {"reveal": {**rule, "n": n}}})
            err = self.fails(4, "crypto", "policy", "ids")
            self.assertIn("scrypt parameter n", err["message"])

    def test_the_shipped_eyeo_refuses_a_key_made_at_the_test_cost(self):
        self.secret_key()
        self.ok("set", "ids", "a", SECRET, env=self.U)
        self.assertEqual(self.key_doc("ids")["policy"]["reveal"]["n"], FAST_KDF["n"])
        self.assertEqual(self.ok("reveal", "ids", "a", env=self.U).stdout, SECRET + "\n")
        before = self.snapshot("ids")
        self.fast_kdf, self.process = False, True       # from here on: eyeo.py itself, as a child process
        for args in (("reveal", "ids", "a"), ("set", "ids", "b", "x"), ("policy", "ids")):
            err = self.fails(4, "crypto", *args, env=self.U)
            self.assertIn("scrypt parameter n", err["message"])
        self.assertEqual(self.snapshot("ids"), before)
        with mock.patch.multiple(eyeo, SCRYPT_DEFAULT=dict(SHIPPED_KDF), SCRYPT_N=SHIPPED_N_RANGE):
            with self.assertRaises(eyeo.EyeoError) as cm:
                eyeo.open("ids", unlock={"ids": UNLOCK}).reveal("a")
            self.assertEqual(cm.exception.code, "crypto")
            with self.assertRaises(eyeo.EyeoError) as cm:   # nor does the library make one when asked
                eyeo.keygen("weak", unlock={"weak": UNLOCK}, kdf={"n": FAST_KDF["n"]})
            self.assertEqual(cm.exception.code, "usage")
        self.assertFalse((self.keys / "weak.key").exists())


class TestKeygenDefault(PolicyBase):
    """A new key needs an unlock string unless the caller says otherwise, at keygen."""

    def test_keygen_without_a_choice_fails_and_writes_nothing(self):
        err = self.fails(2, "usage", "keygen", "ids")
        for needle in ("EYEO_UNLOCK", "EYEO_UNLOCK_FILE", "--unlock-file ids=FILE", "--require ack", "--unprotected",
                       "nothing was written"):
            self.assertIn(needle, err["message"])
        self.assertFalse(self.cfg.exists(), "not even the keys directory")
        # a string for ANOTHER key is not a choice for this one
        self.fails(2, "usage", "keygen", "ids", env={"EYEO_UNLOCK": "other=" + UNLOCK})
        self.assertFalse(self.cfg.exists())
        with self.assertRaises(eyeo.EyeoError) as cm:
            eyeo.keygen("ids")
        self.assertEqual(cm.exception.code, "usage")
        self.assertFalse(self.cfg.exists())

    @shipped_kdf
    def test_keygen_with_the_string_writes_policy_and_check(self):
        r = self.secret_key()
        self.assertEqual(r["require"], "secret")
        self.assertNotIn(UNLOCK, json.dumps(r))
        doc = self.key_doc("ids")
        self.assertEqual(set(doc), {"id", "algo", "key", "created", "policy"})
        self.assertEqual(set(doc["policy"]), {"reveal"})
        rule = doc["policy"]["reveal"]
        self.assertEqual(set(rule), {"require", "kdf", "n", "r", "p", "salt", "check"})
        self.assertEqual((rule["require"], rule["kdf"], rule["n"], rule["r"], rule["p"]),
                         ("secret", "scrypt", 32768, 8, 1))
        salt, check = base64.b64decode(rule["salt"]), base64.b64decode(rule["check"])
        self.assertEqual((len(salt), len(check)), (16, 32))
        self.assertNotIn(UNLOCK, json.dumps(doc))
        self.assert_mode((self.keys / "ids.key"), 0o600)
        _, want = scrypt_independent(base64.b64decode(doc["key"]), "ids", UNLOCK, salt, 32768, 8, 1)
        self.assertEqual(check, want)
        # each key gets its own salt
        self.secret_key("two")
        self.assertNotEqual(self.key_doc("two")["policy"]["reveal"]["salt"], rule["salt"])

    def test_keygen_takes_the_string_from_a_file(self):
        f = self.root / "u.txt"
        f.write_text(UNLOCK + "\n")
        os.chmod(f, 0o600)
        self.okj("keygen", "viaenv", env={"EYEO_UNLOCK_FILE": f"viaenv={f}"})
        self.okj("keygen", "viaopt", "--unlock-file", f"viaopt={f}")
        for keyid in ("viaenv", "viaopt"):
            doc = self.key_doc(keyid)
            rule = doc["policy"]["reveal"]
            _, want = scrypt_independent(base64.b64decode(doc["key"]), keyid, UNLOCK, base64.b64decode(rule["salt"]),
                                         rule["n"], rule["r"], rule["p"])
            self.assertEqual(base64.b64decode(rule["check"]), want, "one trailing newline of the file is dropped")

    def test_opt_out_and_ack_need_no_string(self):
        r = self.okj("keygen", "open", "--unprotected")
        self.assertIsNone(r["require"])
        self.assertEqual(set(self.key_doc("open")), {"id", "algo", "key", "created"})
        r = self.okj("keygen", "guard", "--require", "ack")
        self.assertEqual(r["require"], "ack")
        self.assertEqual(self.key_doc("guard")["policy"], {"reveal": {"require": "ack"}})
        self.fails(2, "usage", "keygen", "x", "--unprotected", "--require", "ack")
        self.fails(2, "usage", "keygen", "x", "--require", "none")
        self.fails(2, "usage", "keygen", "x", "--require", "bogus")
        self.assertFalse((self.keys / "x.key").exists())
        # --require secret is the default spelled out
        self.fails(2, "usage", "keygen", "x", "--require", "secret")
        self.assertEqual(self.okj("keygen", "x", "--require", "secret", env={"EYEO_UNLOCK": "x=" + UNLOCK})["require"],
                         "secret")

    def test_existing_name_is_refused_before_anything_else(self):
        self.secret_key()
        before = (self.keys / "ids.key").read_bytes()
        self.fails(5, "blocked", "keygen", "ids", env=self.U)
        self.fails(5, "blocked", "keygen", "ids")
        self.assertEqual((self.keys / "ids.key").read_bytes(), before)

    def test_first_set_without_the_string_says_what_to_do_and_writes_nothing(self):
        self.secret_key()
        for args, kw in ((("set", "ids", "a", SECRET), {}),
                         (("import", "ids", "a", "--stdin"), {"stdin": '{"x":"y"}'})):
            err = self.fails(3, "not_found", *args, **kw)
            for needle in ("'ids'", "unlock string", "EYEO_UNLOCK_FILE=ids=FILE", "EYEO_UNLOCK='ids=STRING'",
                           "--unlock-file ids=FILE", "--unprotected", "eyeo rekey"):
                self.assertIn(needle, err["message"])
            self.assertFalse(self.store_file("ids").exists())
        self.write_store(self.store_file("ids"), {"p": "plain"}, mode=0o600)
        before = self.snapshot("ids")
        self.fails(3, "not_found", "hide", "ids")
        err = self.fails(4, "crypto", "set", "ids", "a", SECRET, env={"EYEO_UNLOCK": "ids=not the string"})
        self.assertIn("wrong unlock string for key 'ids'", err["message"])
        self.fails(4, "crypto", "hide", "ids", env={"EYEO_UNLOCK": "ids=not the string"})
        self.assertEqual(self.snapshot("ids"), before)
        r = self.okj("set", "ids", "a", SECRET, env=self.U)
        self.assertNotIn(UNLOCK, json.dumps(r))

    @needs_sh
    def test_the_quick_start_works_when_copied_literally(self):
        """The README's quick start, taken from the file as it stands and run in a POSIX shell."""
        readme = (HERE / "README.md").read_text()
        block = readme.split("## Quick start\n\n", 1)[1].split("\n\n", 1)[0]
        lines = block.splitlines()
        self.assertTrue(all(ln.startswith("    ") for ln in lines) and 5 <= len(lines) <= 6, block)
        script = "\n".join(lines)
        for line in ("export EYEO_UNLOCK='house=a string you choose'", "eyeo keygen house ", "eyeo show house ",
                     "eyeo set house ha.password -", "eyeo exec house "):
            self.assertIn(line, script)
        self.assertIn("export EYEO_UNLOCK='house=a string you choose'", eyeo.SHORT)
        self.assertIn("eyeo keygen house --unprotected", eyeo.SHORT)
        shim = self.root / "bin"
        shim.mkdir()
        (shim / "eyeo").write_text(f'#!/bin/sh\nexec {sys.executable} {EYEO} "$@"\n')
        os.chmod(shim / "eyeo", 0o755)
        env = self._env({"PATH": f"{shim}:{os.environ['PATH']}"})
        r = subprocess.run(["sh", "-ec", script], capture_output=True, text=True, env=env, cwd=str(self.work))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('{"ha": {"password": "eyeo:hidden", "username": "bob"}}', r.stdout)
        self.assertNotIn("tok-EXAMPLE", r.stdout + r.stderr)
        self.assertIn("oops: [hidden:ha.password]", r.stdout)       # what the comment beside it promises
        self.okj("keygen", "other", "--unprotected")      # the alternative shown beside it


class TestPolicyParsing(PolicyBase):
    def setUp(self):
        super().setUp()
        self.secret_key()
        self.ok("set", "ids", "a", SECRET, env=self.U)
        self.good = self.key_doc("ids")
        self.rule = self.good["policy"]["reveal"]

    def with_policy(self, policy):
        self.put_key_doc("ids", {**self.good, "policy": policy})

    def test_unknown_or_malformed_policy_is_an_error_never_ignored(self):
        r = self.rule
        ack = {"require": "ack"}
        bad = [
            ("policy not an object", "guarded"), ("policy null", None), ("policy a list", [ack]),
            ("unknown rule", {"reveal": r, "write": {"require": "ack"}}),
            ("unknown rule alone", {"audit": True}),
            ("rule not an object", {"reveal": "ack"}),
            ("require missing", {"reveal": {}}),
            ("require unknown", {"reveal": {"require": "token"}}),
            ("require not a string", {"reveal": {"require": ["ack"]}}),
            ("require wrong case", {"reveal": {"require": "ACK"}}),
            ("ack with an unknown field", {"reveal": {"require": "ack", "note": "x"}}),
            ("ack with secret's fields", {"reveal": {**r, "require": "ack"}}),
            ("secret with an unknown field", {"reveal": {**r, "pepper": "x"}}),
            ("secret without salt", {"reveal": {k: v for k, v in r.items() if k != "salt"}}),
            ("secret without check", {"reveal": {k: v for k, v in r.items() if k != "check"}}),
            ("secret without kdf", {"reveal": {k: v for k, v in r.items() if k != "kdf"}}),
            ("unknown kdf", {"reveal": {**r, "kdf": "argon2id"}}),
            ("n not a power of two", {"reveal": {**r, "n": 30000}}),
            ("n too small", {"reveal": {**r, "n": eyeo.SCRYPT_N[0] >> 1}}),    # the shipped bound: TestShippedKdf
            ("n too large", {"reveal": {**r, "n": 1 << 21}}),
            ("n a string", {"reveal": {**r, "n": "32768"}}),
            ("n a boolean", {"reveal": {**r, "n": True}}),
            ("n a float", {"reveal": {**r, "n": 32768.0}}),
            ("r not 8", {"reveal": {**r, "r": 4}}),
            ("p zero", {"reveal": {**r, "p": 0}}),
            ("p too large", {"reveal": {**r, "p": 17}}),
            ("salt not base64", {"reveal": {**r, "salt": "!!!"}}),
            ("salt wrong length", {"reveal": {**r, "salt": base64.b64encode(b"short").decode()}}),
            ("check wrong length", {"reveal": {**r, "check": base64.b64encode(b"short").decode()}}),
            ("check not a string", {"reveal": {**r, "check": 7}}),
        ]
        before = self.snapshot("ids")
        env = {**self.U, "EYEO_ACK": "ids"}
        for name, policy in bad:
            self.with_policy(policy)
            for args in (("reveal", "ids", "a"), ("set", "ids", "b", "x"), ("show", "ids", "--values", "reveal"),
                         ("policy", "ids")):
                err = self.fails(4, "crypto", *args, env=env)
                self.assertNotIn(SECRET, err["message"], name)
                self.assertNotIn(UNLOCK, err["message"], name)
            self.assertEqual(self.snapshot("ids"), before, name)
            r_ = self.run_eyeo("doctor", "ids", env=env)
            self.assertEqual(r_.returncode, 3, name)
            self.assertEqual(json.loads(r_.stdout)["hidden"]["no_key"], 1, name)
            # shape verbs never load a key
            self.ok("ls", "ids")
            self.assertEqual(self.okj("show", "ids"), {"a": "eyeo:hidden"})

    def test_unknown_policy_is_not_weakened_to_no_policy(self):
        """The dangerous direction: a rule this copy does not know must not open an unprotected key."""
        self.keygen("open")
        self.ok("set", "open", "a", SECRET)
        doc = self.key_doc("open")
        self.put_key_doc("open", {**doc, "policy": {"reveal": {"require": "hardware-token"}}})
        self.fails(4, "crypto", "reveal", "open", "a")
        self.put_key_doc("open", {**doc, "policy": {"reveal": {"require": "ack"}, "export": {"deny": True}}})
        self.fails(4, "crypto", "reveal", "open", "a", "--ack", "open")

    def test_empty_policy_object_is_no_policy(self):
        self.keygen("open")
        self.ok("set", "open", "a", SECRET)
        self.put_key_doc("open", {**self.key_doc("open"), "policy": {}})
        self.assertEqual(self.ok("reveal", "open", "a").stdout, SECRET + "\n")
        self.assertIsNone(self.okj("policy", "open")["require"])


class TestOldKeyFiles(PolicyBase):
    def test_a_key_file_without_policy_behaves_as_before(self):
        self.keys.mkdir(parents=True)
        raw = bytes(range(32))
        self.put_key_doc("old", {"id": "old", "algo": "aes256gcm", "key": base64.b64encode(raw).decode(),
                                 "created": "2026-12-01"})
        self.write_store(self.store_file("old"), {"a": eyeo.seal(raw, "old", SECRET), "p": "plain"}, mode=0o600)
        runs = [self.ok("reveal", "old", "a"), self.ok("show", "old", "--values", "reveal"),
                self.ok("get", "old", "a", "--values", "reveal"), self.ok("set", "old", "b", "two"),
                self.ok("hide", "old"), self.ok("import", "old", "c", "--stdin", stdin='{"x":"imported"}'),
                self.ok("doctor", "old"), self.ok("mask", "old", stdin=f"x {SECRET} y\n"),
                self.ok("exec", "old", "--env", "V=a", "--no-mask", "--", *PRINT_V)]
        self.assertEqual(runs[0].stdout, SECRET + "\n")
        self.assertEqual(runs[-1].stdout, SECRET)
        self.assertEqual(runs[-2].stdout, "x [hidden:a] y\n")
        for r in runs:
            self.assertEqual(r.stderr, NOTICE, "no warning, no note on stderr for a key without a policy")
        rep = json.loads(runs[6].stdout)
        self.assertEqual(rep["keys"], [{"keyid": "old", "file": str(self.keys / "old.key"), "found": True,
                                        "mode": MODE_0600, "require": None}])
        self.assertEqual(rep["hidden"]["verified"], 4)
        store = eyeo.open("old")
        self.assertEqual(store.reveal("a"), SECRET)
        self.assertEqual(store.get("a").reveal(), SECRET)
        # values written before are byte-compatible: an independent AES-GCM decrypt with the key-file key
        stored = self.read_store("old")["b"]
        self.assertEqual(TestVectors.independent_decrypt(raw, stored), "two")


class TestAck(PolicyBase):
    def setUp(self):
        super().setUp()
        self.okj("keygen", "guard", "--require", "ack")
        self.ok("set", "guard", "a", SECRET)
        self.ok("set", "guard", "p", "plain", "--plain")

    REVEALS = (("reveal", "guard", "a"), ("show", "guard", "--values", "reveal"),
               ("get", "guard", "a", "--values", "reveal"),
               ("exec", "guard", "--env", "V=a", "--no-mask", "--", *PRINT_V),
               ("exec", "guard", "--env", "V=a", "--", *PRINT_V))

    def test_every_path_to_the_caller_refuses_without_acknowledgement(self):
        for args in self.REVEALS:
            err = self.fails(5, "blocked", *args)
            for needle in ("'guard'", "guarded", "--ack guard", "EYEO_ACK", "ack='guard'", "reveal.require = ack"):
                self.assertIn(needle, err["message"], args)
            self.assertNotIn(SECRET, err["message"])
        out = self.root / "out.txt"
        self.fails(5, "blocked", "reveal", "guard", "a", "--out", str(out))
        self.assertFalse(out.exists())

    def test_cli_switch(self):
        self.assertEqual(self.ok("reveal", "guard", "a", "--ack", "guard").stdout, SECRET + "\n")
        self.assertEqual(self.okj("show", "guard", "--values", "reveal", "--ack", "guard"), {"a": SECRET, "p": "plain"})
        self.assertEqual(self.okj("get", "guard", "a", "--values", "reveal", "--ack", "guard"), SECRET)
        r = self.ok("exec", "guard", "--env", "V=a", "--ack", "guard", "--no-mask", "--", *PRINT_V)
        self.assertEqual(r.stdout, SECRET)
        self.fails(5, "blocked", "reveal", "guard", "a", "--ack", "other")
        self.assertEqual(self.ok("reveal", "guard", "a", "--ack", "other", "--ack", "guard").stdout, SECRET + "\n")
        self.fails(2, "usage", "reveal", "guard", "a", "--ack", "Not An Id")

    def test_environment_names_the_key(self):
        for value in ("guard", "other,guard", "guard,other"):
            for args in self.REVEALS:
                self.ok(*args, env={"EYEO_ACK": value})
        self.assertEqual(self.ok("reveal", "guard", "a", env={"EYEO_ACK": "guard"}).stdout, SECRET + "\n")
        # naming a different key, or a blanket value, opens nothing
        for value in ("other", "house,other", "guar", "guardx"):
            for args in self.REVEALS:
                self.fails(5, "blocked", *args, env={"EYEO_ACK": value})
        for value in ("1", "*", "all", "true", "yes"):
            r = self.run_eyeo("reveal", "guard", "a", env={"EYEO_ACK": value})
            self.assertIn(r.returncode, (2, 5), value)
            self.assertEqual(r.stdout, "")
        for value in ("", "guard,", ",guard", "guard other", "guard, other", "*", "GUARD"):
            self.fails(2, "usage", "reveal", "guard", "a", env={"EYEO_ACK": value})

    def test_library_argument(self):
        store = eyeo.open("guard")
        sec = store.get("a")
        for call in (lambda: sec.reveal(), lambda: store.reveal("a"), lambda: store.reveal(""),
                     lambda: store.show(values="reveal"), lambda: sec.reveal(ack="other"),
                     lambda: store.reveal("a", ack=["other"]), lambda: sec.reveal(ack=())):
            with self.assertRaises(eyeo.EyeoError) as cm:
                call()
            self.assertEqual((cm.exception.code, cm.exception.exit), ("blocked", 5))
            self.assertIn("'guard'", cm.exception.message)
            self.assertNotIn(SECRET, cm.exception.message)
        self.assertEqual(sec.reveal(ack="guard"), SECRET)
        self.assertEqual(sec.reveal(ack=["other", "guard"]), SECRET)
        self.assertEqual(store.reveal("a", ack="guard"), SECRET)
        self.assertEqual(store.reveal("", ack={"guard"}), {"a": SECRET, "p": "plain"})
        self.assertEqual(store.show(values="reveal", ack="guard"), {"a": SECRET, "p": "plain"})
        for bad in (True, 1, ["Bad Id"], [1]):
            with self.assertRaises(eyeo.EyeoError) as cm:
                sec.reveal(ack=bad)
            self.assertEqual(cm.exception.code, "usage", bad)
        with mock.patch.dict(os.environ, {"EYEO_ACK": "guard"}):
            self.assertEqual(sec.reveal(), SECRET)
            self.assertEqual(store.reveal("a"), SECRET)
        with mock.patch.dict(os.environ, {"EYEO_ACK": "other"}):
            with self.assertRaises(eyeo.EyeoError):
                sec.reveal()
        with self.assertRaises(eyeo.EyeoError):   # an acknowledgement does not outlive its call
            sec.reveal()

    def test_what_never_reaches_the_caller_needs_no_acknowledgement(self):
        self.ok("ls", "guard")
        self.assertEqual(self.okj("show", "guard"), {"a": "eyeo:hidden", "p": "plain"})
        self.ok("show", "guard", "--values", "raw")
        self.assertEqual(self.ok("reveal", "guard", "p").stdout, "plain\n")       # a plain value: no key involved
        self.assertEqual(self.okj("doctor", "guard")["hidden"]["verified"], 1)
        self.assertEqual(self.okj("doctor", "guard")["keys"][0]["require"], "ack")
        self.assertEqual(self.ok("mask", "guard", stdin=f"x {SECRET} y\n").stdout, "x [hidden:a] y\n")
        self.ok("set", "guard", "b", "two")
        self.ok("set", "guard", "c", "plain three", "--plain")
        self.assertEqual(self.okj("hide", "guard")["hidden_count"], 2)
        self.ok("import", "guard", "d", "--stdin", stdin='{"x":"y"}')
        self.ok("del", "guard", "d", "--force")
        store = eyeo.open("guard")
        self.assertEqual(store.mask(f"x {SECRET} y"), "x [hidden:a] y")
        self.assertEqual(store.doctor()["hidden"]["failed"], 0)

    def test_mixed_store_each_guarded_key_must_be_named(self):
        self.okj("keygen", "guard2", "--require", "ack")
        self.keygen("open")
        self.ok("set", "guard", "b", "two", "--key", "guard2")
        self.ok("set", "guard", "c", "three", "--key", "open")
        self.assertEqual(self.ok("reveal", "guard", "c").stdout, "three\n")
        self.fails(5, "blocked", "show", "guard", "--values", "reveal", "--ack", "guard")
        err = self.fails(5, "blocked", "show", "guard", "--values", "reveal", env={"EYEO_ACK": "guard"})
        self.assertIn("'guard2'", err["message"])
        want = {"a": SECRET, "p": "plain", "b": "two", "c": "three"}
        self.assertEqual(self.okj("show", "guard", "--values", "reveal", "--ack", "guard", "--ack", "guard2"), want)
        self.assertEqual(self.okj("show", "guard", "--values", "reveal", "--ack", "guard2",
                                  env={"EYEO_ACK": "guard"}), want)

    def test_exec_does_not_pass_the_acknowledgement_on(self):
        r = self.ok("exec", "guard", "--env", "V=a", "--no-mask", "--",
                    *child("put('/'.join(os.environ.get(v, 'unset') for v in "
                           "('EYEO_ACK', 'EYEO_UNLOCK', 'EYEO_UNLOCK_FILE', 'KEEP')) + '\\n')"),
                    env={"EYEO_ACK": "guard", "EYEO_UNLOCK": "nobody=x y", "EYEO_UNLOCK_FILE": "nobody=/nonexistent",
                         "KEEP": "kept"})
        self.assertEqual(r.stdout, "unset/unset/unset/kept\n")


class TestSecret(PolicyBase):
    def setUp(self):
        super().setUp()
        self.secret_key()
        self.ok("set", "ids", "a", SECRET, env=self.U)
        self.ok("set", "ids", "p", "plain", "--plain")
        self.A = self.U

    def test_round_trip_every_verb(self):
        self.assertEqual(self.ok("reveal", "ids", "a", env=self.A).stdout, SECRET + "\n")
        self.assertEqual(self.okj("show", "ids", "--values", "reveal", env=self.A), {"a": SECRET, "p": "plain"})
        self.ok("set", "ids", "n", '{"k":[1,2]}', "--json", env=self.U)
        self.assertEqual(self.okj("hide", "ids", env=self.U)["hidden_count"], 1)
        self.ok("import", "ids", "imp", "--stdin", stdin='{"x":"imported"}', env=self.U)
        self.assertEqual(self.okj("show", "ids", "--values", "reveal", env=self.A),
                         {"a": SECRET, "p": "plain", "n": {"k": [1, 2]}, "imp": {"x": "imported"}})
        rep = self.okj("doctor", "ids", env=self.U)
        self.assertEqual(rep["hidden"], {"total": 4, "verified": 4, "failed": 0, "unreadable": 0, "no_key": 0})
        self.assertEqual(rep["keys"][0]["require"], "secret")
        self.assertNotIn("check", rep["keys"][0])
        self.assertEqual(self.ok("mask", "ids", stdin=f"x {SECRET} y\n", env=self.U).stdout, "x [hidden:a] y\n")
        r = self.ok("exec", "ids", "--env", "V=a", "--no-mask", "--", *PRINT_V, env=self.A)
        self.assertEqual(r.stdout, SECRET)

    def test_the_key_file_alone_decrypts_nothing(self):
        doc = self.key_doc("ids")
        raw = base64.b64decode(doc["key"])
        stored = self.read_store("ids")["a"]
        self.assertRegex(stored, r"^eyeo:[A-Za-z0-9_-]+$")
        self.assertEqual(b64u_decode(stored[5:])[0], 1, "the value format is unchanged: version byte 0x01")
        with self.assertRaises(Exception):
            TestVectors.independent_decrypt(raw, stored)
        with self.assertRaises(eyeo.EyeoError):
            eyeo.unseal(raw, stored)
        rule = doc["policy"]["reveal"]
        key, _ = scrypt_independent(raw, "ids", UNLOCK, base64.b64decode(rule["salt"]), rule["n"], rule["r"], rule["p"])
        self.assertEqual(TestVectors.independent_decrypt(key, stored), SECRET)
        # and the check value is not the cipher key, nor does it decrypt
        with self.assertRaises(Exception):
            TestVectors.independent_decrypt(base64.b64decode(rule["check"]), stored)

    @shipped_kdf
    def test_shape_verbs_work_without_the_string(self):
        self.ok("ls", "ids")
        self.assertEqual(self.okj("ls", "ids", "a")["entries"][0]["keyid"], "ids")
        self.assertEqual(self.okj("show", "ids"), {"a": "eyeo:hidden", "p": "plain"})
        self.ok("show", "ids", "--values", "raw")
        self.assertEqual(self.okj("get", "ids", "a"), "eyeo:hidden")
        self.assertEqual(self.ok("reveal", "ids", "p").stdout, "plain\n")
        self.ok("set", "ids", "q", "more plain", "--plain")
        self.ok("del", "ids", "q")
        self.assertEqual(self.okj("policy", "ids"), {"keyid": "ids", "file": str(self.keys / "ids.key"),
                                                     "require": "secret", "kdf": "scrypt", "n": 32768, "r": 8, "p": 1})

    DECRYPTS = (("reveal", "ids", "a"), ("show", "ids", "--values", "reveal"),
                ("get", "ids", "a", "--values", "reveal"), ("mask", "ids"),
                ("exec", "ids", "--env", "V=a", "--", *PRINT_V))
    ENCRYPTS = (("set", "ids", "b", "x"), ("hide", "ids"), ("import", "ids", "c", "--stdin"))

    def test_missing_string(self):
        before = self.snapshot("ids")
        for args in self.DECRYPTS + self.ENCRYPTS:
            err = self.fails(3, "not_found", *args, stdin='{"x":"y"}')
            self.assertIn("needs an unlock string", err["message"], args)
            self.assertIn("'ids'", err["message"])
            self.assertNotIn(SECRET, err["message"])
        # a string that names another key is a missing string
        for args in self.DECRYPTS + self.ENCRYPTS:
            self.fails(3, "not_found", *args, stdin='{"x":"y"}', env={"EYEO_UNLOCK": "other=" + UNLOCK})
        self.assertEqual(self.snapshot("ids"), before)
        r = self.run_eyeo("doctor", "ids")
        self.assertEqual(r.returncode, 3)
        rep = json.loads(r.stdout)
        self.assertEqual(rep["hidden"], {"total": 1, "verified": 0, "failed": 0, "unreadable": 0, "no_key": 1})
        self.assertEqual((rep["keys"][0]["require"], rep["keys"][0]["usable"]), ("secret", False))
        self.assertIn("needs an unlock string", rep["keys"][0]["problem"])

    def test_wrong_string(self):
        before = self.snapshot("ids")
        wrong = "not the string EXAMPLE"
        env = {"EYEO_UNLOCK": "ids=" + wrong}
        for args in self.DECRYPTS + self.ENCRYPTS:
            r = self.run_eyeo(*args, stdin='{"x":"y"}', env=env)
            self.assertEqual(r.returncode, 4, args)
            self.assertEqual(r.stdout, "", "no plaintext, no partial output")
            err = self.error_of(r)
            self.assertEqual(err["code"], "crypto")
            self.assertIn("wrong unlock string for key 'ids'", err["message"], args)
            for leak in (SECRET, wrong, UNLOCK):
                self.assertNotIn(leak, r.stderr)
        self.assertEqual(self.snapshot("ids"), before)
        # near misses are wrong strings too: nothing is trimmed or normalised
        for near in (UNLOCK + " ", " " + UNLOCK, UNLOCK.upper(), UNLOCK + "\n"):
            self.fails(4, "crypto", "reveal", "ids", "a", env={"EYEO_UNLOCK": "ids=" + near})
        r = self.run_eyeo("doctor", "ids", env=env)
        self.assertEqual(r.returncode, 3)
        rep = json.loads(r.stdout)
        self.assertEqual(rep["hidden"], {"total": 1, "verified": 0, "failed": 0, "unreadable": 0, "no_key": 1})
        self.assertIs(rep["keys"][0]["check"], False)
        self.assertNotIn(wrong, r.stdout + r.stderr)

    def test_corrupt_value_is_told_apart_from_a_wrong_string(self):
        stored = self.read_store("ids")["a"]
        raw = b64u_decode(stored[5:])
        self.write_store(self.store_file("ids"), {"a": "eyeo:" + b64u(raw[:-1] + bytes([raw[-1] ^ 1]))}, mode=0o600)
        err = self.fails(4, "crypto", "reveal", "ids", "a", env=self.A)
        self.assertIn("decryption failed", err["message"])
        self.assertNotIn("wrong unlock string", err["message"])
        r = self.run_eyeo("doctor", "ids", env=self.U)
        self.assertEqual(r.returncode, 4)
        self.assertEqual(json.loads(r.stdout)["hidden"]["failed"], 1)

    def test_the_check_value_verifies_but_does_not_gate_decryption(self):
        doc = self.key_doc("ids")
        rule = dict(doc["policy"]["reveal"])
        rule["check"] = base64.b64encode(bytes(32)).decode()
        self.put_key_doc("ids", {**doc, "policy": {"reveal": rule}})
        # right string, damaged check value: what decrypts still decrypts ...
        self.assertEqual(self.ok("reveal", "ids", "a", env=self.A).stdout, SECRET + "\n")
        rep = self.okj("doctor", "ids", env=self.U)
        self.assertEqual(rep["hidden"]["verified"], 1)
        self.assertIs(rep["keys"][0]["check"], False)
        # ... but nothing new is hidden under a string the key file cannot vouch for
        before = self.snapshot("ids")
        self.fails(4, "crypto", "set", "ids", "b", "x", env=self.U)
        self.assertEqual(self.snapshot("ids"), before)

    def test_the_string_is_the_explicit_act_no_acknowledgement_on_top(self):
        for args in (("reveal", "ids", "a"), ("show", "ids", "--values", "reveal"),
                     ("exec", "ids", "--env", "V=a", "--", "true")):
            self.ok(*args, env=self.U)
        # and an acknowledgement is no substitute for the string
        self.fails(3, "not_found", "reveal", "ids", "a", "--ack", "ids")
        self.fails(3, "not_found", "reveal", "ids", "a", env={"EYEO_ACK": "ids"})

    def test_string_from_a_file(self):
        f = self.root / "unlock.txt"
        f.write_text(UNLOCK + "\n")
        os.chmod(f, 0o600)
        self.assertEqual(self.ok("reveal", "ids", "a", "--unlock-file", f"ids={f}").stdout, SECRET + "\n")
        env = {"EYEO_UNLOCK_FILE": f"other=/nonexistent{SEP}ids={f}"}
        r = self.ok("reveal", "ids", "a", env=env)
        self.assertEqual((r.stdout, r.stderr), (SECRET + "\n", NOTICE))
        self.ok("set", "ids", "b", "two", env=env)
        self.ok("doctor", "ids", "--unlock-file", f"ids={f}")
        self.assertEqual(self.ok("mask", "ids", "--unlock-file", f"ids={f}", stdin=SECRET).stdout, "[hidden:a]")
        f.write_text(UNLOCK)                                   # no trailing newline: the same string
        self.ok("reveal", "ids", "a", env=env)
        f.write_text(UNLOCK + "\n\n")                          # only ONE newline is dropped
        self.fails(4, "crypto", "reveal", "ids", "a", env=env)
        f.write_text(UNLOCK + "\n")
        if not WINDOWS:                                        # a mode others can read: POSIX only (SPEC 10)
            os.chmod(f, 0o644)
            r = self.ok("reveal", "ids", "a", env=env)
            self.assertIn("warning: unlock file", r.stderr)
            self.assertNotIn(UNLOCK, r.stderr)
            os.chmod(f, 0o600)
        f.write_text("")
        self.fails(2, "usage", "reveal", "ids", "a", env=env)
        f.write_text("\n")
        self.fails(2, "usage", "reveal", "ids", "a", env=env)
        f.write_bytes(b"\xff\xfe bad")
        self.fails(2, "usage", "reveal", "ids", "a", env=env)
        f.unlink()
        self.fails(3, "not_found", "reveal", "ids", "a", env=env)

    def test_sources_exactly_one_and_never_echoed(self):
        f = self.root / "unlock.txt"
        f.write_text(UNLOCK)
        os.chmod(f, 0o600)
        cases = [
            (2, {"EYEO_UNLOCK": "ids=" + UNLOCK, "EYEO_UNLOCK_FILE": f"ids={f}"}, ()),
            (2, {"EYEO_UNLOCK": "ids=" + UNLOCK}, ("--unlock-file", f"ids={f}")),
            (2, {"EYEO_UNLOCK_FILE": f"ids={f}"}, ("--unlock-file", f"ids={f}")),
            (2, {"EYEO_UNLOCK": UNLOCK}, ()),                       # no KEYID= in front
            (2, {"EYEO_UNLOCK": "ids="}, ()),
            (2, {"EYEO_UNLOCK": "Bad Id=" + UNLOCK}, ()),
            (2, {"EYEO_UNLOCK_FILE": str(f)}, ()),
            (2, {"EYEO_UNLOCK_FILE": f"ids={f}{SEP}ids={f}"}, ()),
            (2, {"EYEO_UNLOCK_FILE": f"ids={f}{SEP}"}, ()),
            (2, {"EYEO_UNLOCK_FILE": "ids="}, ()),
            (2, {}, ("--unlock-file", str(f))),
            (2, {}, ("--unlock-file", f"ids={f}", "--unlock-file", f"ids={f}")),
            (3, {"EYEO_UNLOCK": "idsx=" + UNLOCK}, ()),
            (3, {"EYEO_UNLOCK_FILE": f"other={f}"}, ()),
        ]
        for code, env, opts in cases:
            r = self.run_eyeo("reveal", "ids", "a", *opts, env=env)
            self.assertEqual(r.returncode, code, (env, opts, r.stderr))
            self.assertEqual(r.stdout, "")
            self.assertNotIn(UNLOCK, r.stderr)
            self.assertNotIn(SECRET, r.stderr)
            self.assertNotIn("correct horse", r.stderr)
        # there is no way to pass the string itself on the command line
        for opt in ("--unlock", "--unlock-string", "--secret", "--passphrase"):
            r = self.run_eyeo("reveal", "ids", "a", opt, UNLOCK)
            self.assertEqual(r.returncode, 2, opt)
            self.assertNotIn(UNLOCK, r.stderr)
        # a malformed $EYEO_UNLOCK does not disturb work that needs no unlock string
        self.ok("show", "ids", env={"EYEO_UNLOCK": "garbage"})

    def test_mixed_store_two_secret_keys_and_an_old_one(self):
        self.okj("keygen", "two", env={"EYEO_UNLOCK": "two=second string EXAMPLE"})
        self.keygen("open")
        f1, f2 = self.root / "u1", self.root / "u2"
        f1.write_text(UNLOCK)
        f2.write_text("second string EXAMPLE")
        os.chmod(f1, 0o600)
        os.chmod(f2, 0o600)
        both = {"EYEO_UNLOCK_FILE": f"ids={f1}{SEP}two={f2}"}
        self.ok("set", "ids", "b", "under two", "--key", "two", env=both)
        self.ok("set", "ids", "c", "under open", "--key", "open")
        self.assertEqual(self.ok("reveal", "ids", "c").stdout, "under open\n")
        self.assertEqual(self.okj("show", "ids", "--values", "reveal", env=both),
                         {"a": SECRET, "p": "plain", "b": "under two", "c": "under open"})
        self.assertEqual(self.okj("doctor", "ids", env=both)["hidden"]["verified"], 3)
        # one string missing: that key's values are no_key, the rest verify
        r = self.run_eyeo("doctor", "ids", env=self.U)
        self.assertEqual(r.returncode, 3)
        self.assertEqual(json.loads(r.stdout)["hidden"], {"total": 3, "verified": 2, "failed": 0, "unreadable": 0,
                                                          "no_key": 1})
        # each string opens only its own key
        swapped = {"EYEO_UNLOCK_FILE": f"ids={f2}{SEP}two={f1}"}
        self.fails(4, "crypto", "show", "ids", "--values", "reveal", env=swapped)
        self.assertEqual(self.ok("reveal", "ids", "b", env={"EYEO_UNLOCK_FILE": f"two={f2}"}).stdout,
                         "under two\n")

    def test_library(self):
        with self.assertRaises(eyeo.EyeoError) as cm:
            eyeo.open("ids").reveal("a")
        self.assertEqual(cm.exception.code, "not_found")
        store = eyeo.open("ids", unlock={"ids": UNLOCK})
        self.assertEqual(store.reveal("a"), SECRET)
        self.assertEqual(store.get("a").reveal(ack="ids"), SECRET)
        self.assertEqual(store.set("b", "two"), "ids")
        self.assertEqual(store.mask(f"x {SECRET} y"), "x [hidden:a] y")
        self.assertEqual(store.doctor()["hidden"]["verified"], 2)
        self.assertEqual(store.reveal("a"), SECRET)
        wrong = eyeo.open("ids", unlock={"ids": "nope EXAMPLE"})
        for call in (lambda: wrong.reveal("a"), lambda: wrong.set("c", "x"), lambda: wrong.mask("t"),
                     lambda: wrong.get("a").reveal(ack="ids")):
            with self.assertRaises(eyeo.EyeoError) as cm:
                call()
            self.assertEqual(cm.exception.code, "crypto")
            self.assertIn("wrong unlock string", cm.exception.message)
            self.assertNotIn("nope EXAMPLE", cm.exception.message)
        with mock.patch.dict(os.environ, self.U):
            self.assertEqual(eyeo.open("ids").reveal("a"), SECRET)
            with self.assertRaises(eyeo.EyeoError) as cm:     # argument and environment both name the key
                store.reveal("a")
            self.assertEqual(cm.exception.code, "usage")
        for bad in ("just a string", {"ids": ""}, {"ids": 5}, {"Bad Id": "x"}, [("ids", UNLOCK)]):
            with self.assertRaises(eyeo.EyeoError) as cm:
                eyeo.open("ids", unlock=bad)
            self.assertEqual(cm.exception.code, "usage")
        f = self.root / "u"
        f.write_text(UNLOCK + "\n")
        os.chmod(f, 0o600)
        self.assertEqual(eyeo.read_unlock_file(f), UNLOCK)
        self.assertEqual(eyeo.key_policy("ids")["require"], "secret")
        path = eyeo.keygen("lib", unlock={"lib": UNLOCK}, kdf={"n": 1 << 14})
        self.assertEqual(json.loads(path.read_text())["policy"]["reveal"]["n"], 16384)
        for bad in ({"n": 1000}, {"r": 4}, {"x": 1}, {"p": 99}):
            with self.assertRaises(eyeo.EyeoError):
                eyeo.keygen("lib2", unlock={"lib2": UNLOCK}, kdf=bad)
        self.assertFalse((self.keys / "lib2.key").exists())

    def test_derivation_happens_once_per_operation(self):
        for i in range(5):
            self.ok("set", "ids", f"v{i}", f"value-{i}", env=self.U)
        store = eyeo.open("ids", unlock={"ids": UNLOCK})
        real = eyeo.derive
        for op, want in ((lambda: store.reveal(""), 1), (lambda: store.doctor(), 1),
                         (lambda: store.mask("text"), 1), (lambda: store.hide(), 1), (lambda: store.hide(), 0),
                         (lambda: store.import_value("imp", {"a": "x", "b": "y", "c": "z"}), 1),
                         (lambda: store.show(), 0), (lambda: store.ls(), 0),
                         (lambda: [s.reveal(ack="ids") for s in store.get("").values() if isinstance(s, eyeo.Secret)], 1)):
            with mock.patch.object(eyeo, "derive", side_effect=real) as m:
                op()
            self.assertEqual(m.call_count, want)


class TestRekey(PolicyBase):
    def setUp(self):
        super().setUp()
        self.keygen("old")
        self.keygen("other")
        self.ok("set", "data", "a", SECRET, "--key", "old")
        self.ok("set", "data", "deep.list", '["x", {"y": "z"}]', "--json", "--key", "old")
        self.ok("set", "data", "keep", "under other", "--key", "other")
        self.ok("set", "data", "p", "plain", "--plain")
        self.plain = {"a": SECRET, "deep": {"list": ["x", {"y": "z"}]}, "keep": "under other", "p": "plain"}

    def keyids(self, name="data"):
        return {e["path"]: e["keyid"] for e in self.okj("ls", name, "--depth", "0")["entries"] if e["hidden"]}

    def test_plain_to_secret_new_string_and_back(self):
        self.secret_key("s1", "first string EXAMPLE")
        self.secret_key("s2", "second string EXAMPLE")
        self.keygen("back")
        self.okj("keygen", "guard", "--require", "ack")
        f1, f2 = self.root / "u1", self.root / "u2"
        f1.write_text("first string EXAMPLE\n")
        f2.write_text("second string EXAMPLE\n")
        os.chmod(f1, 0o600)
        os.chmod(f2, 0o600)
        env = {"EYEO_UNLOCK_FILE": f"s1={f1}{SEP}s2={f2}"}
        other_before = self.read_store("data")["keep"]
        mode_before = stat.S_IMODE(self.store_file("data").stat().st_mode)
        # plain key -> secret policy
        r = self.okj("rekey", "data", "--from", "old", "--to", "s1", env=env)
        self.assertEqual(r, {"ok": True, "action": "rekey", "store": "data", "file": str(self.store_file("data")),
                             "from": "old", "to": "s1", "rekeyed": 2})
        self.assertEqual(self.keyids(), {"a": "s1", "deep.list": "s1", "keep": "other"})
        (self.keys / "old.key").unlink()                                 # the old key is no longer needed
        acks = ("--ack", "guard",)
        self.assertEqual(self.okj("show", "data", "--values", "reveal", *acks, env=env), self.plain)
        self.fails(3, "not_found", "show", "data", "--values", "reveal", *acks)       # now it needs the string
        # changing the unlock string = another key
        self.fails(3, "not_found", "rekey", "data", "--from", "s1", "--to", "s2", env={"EYEO_UNLOCK_FILE": f"s1={f1}"})
        self.fails(3, "not_found", "rekey", "data", "--from", "s1", "--to", "s2", env={"EYEO_UNLOCK_FILE": f"s2={f2}"})
        self.assertEqual(self.okj("rekey", "data", "--from", "s1", "--to", "s2", env=env)["rekeyed"], 2)
        self.assertEqual(self.okj("show", "data", "--values", "reveal", *acks,
                                  env={"EYEO_UNLOCK_FILE": f"s2={f2}"}), self.plain)
        # secret -> ack -> plain
        self.okj("rekey", "data", "--from", "s2", "--to", "guard", env={"EYEO_UNLOCK_FILE": f"s2={f2}"})
        self.fails(5, "blocked", "show", "data", "--values", "reveal")
        self.assertEqual(self.okj("show", "data", "--values", "reveal", *acks), self.plain)
        self.fails(5, "blocked", "rekey", "data", "--from", "guard", "--to", "back")
        self.okj("rekey", "data", "--from", "guard", "--to", "back", "--ack", "guard")
        self.assertEqual(self.okj("show", "data", "--values", "reveal"), self.plain)
        self.assertEqual(self.keyids(), {"a": "back", "deep.list": "back", "keep": "other"})
        self.assertEqual(self.read_store("data")["keep"], other_before, "values under other keys: untouched bytes")
        self.assertEqual(stat.S_IMODE(self.store_file("data").stat().st_mode), mode_before)
        self.assertEqual(self.okj("doctor", "data")["hidden"]["verified"], 3)
        self.assertEqual(list(self.read_store("data")), ["a", "deep", "keep", "p"], "key order preserved")

    def test_failure_changes_nothing(self):
        self.keygen("new")
        self.secret_key("s1")
        doc = self.read_store("data")
        raw = b64u_decode(doc["deep"]["list"][5:])
        doc["deep"]["list"] = "eyeo:" + b64u(raw[:-1] + bytes([raw[-1] ^ 1]))       # one value under old is corrupt
        self.write_store(self.store_file("data"), doc, mode=0o600)
        before = self.snapshot("data")
        err = self.fails(4, "crypto", "rekey", "data", "--from", "old", "--to", "new")
        self.assertIn("deep.list", err["message"])
        self.assertNotIn(SECRET, err["message"])
        self.assertEqual(self.snapshot("data"), before)
        self.assertEqual([f.name for f in self.cfg.iterdir() if f.name.endswith(".tmp")], [])
        with self.assertRaises(eyeo.EyeoError):
            eyeo.open("data").rekey("old", "new")
        self.assertEqual(self.snapshot("data"), before)

    def test_refusals_change_nothing(self):
        self.keygen("new")
        self.secret_key("s1")
        before = self.snapshot("data")
        self.fails(2, "usage", "rekey", "data", "--from", "old", "--to", "old")
        self.fails(2, "usage", "rekey", "data", "--from", "old")
        self.fails(2, "usage", "rekey", "data", "--to", "new")
        self.fails(2, "usage", "rekey", "data", "--from", "Bad Id", "--to", "new")
        self.fails(3, "not_found", "rekey", "data", "--from", "old", "--to", "nokey")
        self.fails(3, "not_found", "rekey", "nostore", "--from", "old", "--to", "new")
        self.fails(3, "not_found", "rekey", "data", "--from", "old", "--to", "s1")                 # new string missing
        err = self.fails(4, "crypto", "rekey", "data", "--from", "old", "--to", "s1", env={"EYEO_UNLOCK": "s1=typo"})
        self.assertIn("wrong unlock string for key 's1'", err["message"])
        (self.keys / "old.key").rename(self.keys / "old.away")
        self.fails(3, "not_found", "rekey", "data", "--from", "old", "--to", "new")                # old key gone
        (self.keys / "old.away").rename(self.keys / "old.key")
        self.assertEqual(self.snapshot("data"), before)
        # nothing under OLD: a receipt with 0, file untouched
        self.assertEqual(self.okj("rekey", "data", "--from", "new", "--to", "old")["rekeyed"], 0)
        self.assertEqual(self.snapshot("data"), before)

    def test_unreadable_values(self):
        self.keygen("new")
        doc = self.read_store("data")
        # an unreadable value that clearly names another key is left alone
        doc["foreign"] = craft(version=9, keyid=b"other")
        self.write_store(self.store_file("data"), doc, mode=0o600)
        self.assertEqual(self.okj("rekey", "data", "--from", "old", "--to", "new")["rekeyed"], 2)
        self.assertEqual(self.read_store("data")["foreign"], doc["foreign"])
        # one that names the old key, or names nothing readable, stops everything
        for bad in (craft(version=9, keyid=b"new"), BAD):
            doc = self.read_store("data")
            doc["foreign"] = bad
            self.write_store(self.store_file("data"), doc, mode=0o600)
            before = self.snapshot("data")
            err = self.fails(4, "crypto", "rekey", "data", "--from", "new", "--to", "old")
            self.assertIn("nothing was changed", err["message"])
            self.assertEqual(self.snapshot("data"), before)

    def test_library(self):
        self.keygen("new")
        store = eyeo.open("data")
        self.assertEqual(store.rekey("old", "new"), 2)
        self.assertEqual(store.rekey("old", "new"), 0)
        self.assertEqual(store.reveal(""), self.plain)
        with self.assertRaises(eyeo.EyeoError) as cm:
            store.rekey("new", "new")
        self.assertEqual(cm.exception.code, "usage")

    @needs_symlink
    def test_symlinked_store_stays_a_symlink(self):
        self.keygen("new")
        target = self.root / "app" / "config.json"
        target.parent.mkdir()
        self.store_file("data").rename(target)
        self.ok("link", "data", str(target))
        self.assertEqual(self.okj("rekey", "data", "--from", "old", "--to", "new")["rekeyed"], 2)
        self.assertTrue(self.store_file("data").is_symlink())
        self.assertEqual(self.okj("show", "data", "--values", "reveal"), self.plain)


class TestPolicyVerb(PolicyBase):
    def test_show_and_ack_edits(self):
        self.keygen("k")
        self.ok("set", "k", "a", SECRET)
        kf = self.keys / "k.key"
        doc = self.key_doc("k")
        self.assertEqual(self.okj("policy", "k"), {"keyid": "k", "file": str(kf), "require": None})
        r = self.okj("policy", "k", "--require", "ack")
        self.assertEqual(r, {"ok": True, "action": "policy", "keyid": "k", "file": str(kf), "require": "ack",
                             "changed": True})
        self.assertEqual(self.key_doc("k"), {**doc, "policy": {"reveal": {"require": "ack"}}})
        self.assert_mode(kf, 0o600)
        self.assertNotIn(doc["key"], json.dumps(r))
        self.assertFalse(self.okj("policy", "k", "--require", "ack")["changed"])
        self.fails(5, "blocked", "reveal", "k", "a")
        self.assertEqual(self.ok("reveal", "k", "a", "--ack", "k").stdout, SECRET + "\n")   # same cipher key
        # taking the guard off needs the acknowledgement
        before = kf.read_bytes()
        err = self.fails(5, "blocked", "policy", "k", "--unprotected")
        self.assertIn("--ack k", err["message"])
        self.fails(5, "blocked", "policy", "k", "--unprotected", "--ack", "other")
        self.assertEqual(kf.read_bytes(), before)
        self.assertTrue(self.okj("policy", "k", "--unprotected", "--ack", "k")["changed"])
        self.assertEqual(self.key_doc("k"), doc)
        self.assertEqual(self.ok("reveal", "k", "a").stdout, SECRET + "\n")
        self.fails(2, "usage", "policy", "k", "--require", "ack", "--unprotected")
        self.fails(2, "usage", "policy", "k", "--require", "bogus")
        self.fails(3, "not_found", "policy", "nokey")
        d = self.root / "elsewhere"
        self.okj("keygen", "e", "--dir", str(d), "--unprotected")
        self.assertEqual(self.okj("policy", "e", "--dir", str(d), "--require", "ack")["require"], "ack")
        self.assertEqual(self.okj("policy", "e", env={"EYEO_KEY_PATH": str(d)})["require"], "ack")
        self.assertEqual(eyeo.key_policy("k")["require"], None)
        self.assertTrue(eyeo.set_policy("k", "ack"))
        with self.assertRaises(eyeo.EyeoError):
            eyeo.set_policy("k", None)
        self.assertTrue(eyeo.set_policy("k", None, ack="k"))

    def test_secret_cannot_be_edited_in_or_out(self):
        self.keygen("k")
        self.secret_key()
        for args in (("policy", "k", "--require", "secret"), ("policy", "ids", "--unprotected", "--ack", "ids"),
                     ("policy", "ids", "--require", "ack", "--ack", "ids"), ("policy", "ids", "--require", "secret")):
            before = {n: (self.keys / f"{n}.key").read_bytes() for n in ("k", "ids")}
            err = self.fails(5, "blocked", *args, env=self.U)
            for needle in ("eyeo keygen NEWID", "eyeo rekey STORE --from", "EVERY store", "eyeo doctor",
                           "Nothing was changed"):
                self.assertIn(needle, err["message"], args)
            self.assertEqual({n: (self.keys / f"{n}.key").read_bytes() for n in ("k", "ids")}, before)


class TestDerivedVectors(unittest.TestCase):
    """vectors.json 'derived' (SPEC 9.3) checked with hashlib.scrypt and a direct AES-GCM decrypt."""

    def test_derived_cases(self):
        cases = json.loads((HERE / "vectors.json").read_text(encoding="utf-8"))["derived"]
        self.assertGreaterEqual(len(cases), 3)
        self.assertTrue(any(not c["unlock"].isascii() for c in cases))
        self.assertTrue(any(c["n"] == eyeo.SCRYPT_DEFAULT["n"] for c in cases))
        for c in cases:
            key, salt = base64.b64decode(c["key"]), base64.b64decode(c["salt"])
            self.assertEqual((c["kdf"], len(key), len(salt)), ("scrypt", 32, 16))
            want_key, want_check = scrypt_independent(key, c["keyid"], c["unlock"], salt, c["n"], c["r"], c["p"])
            self.assertEqual((base64.b64decode(c["cipher_key"]), base64.b64decode(c["check"])),
                             (want_key, want_check), c["name"])
            self.assertEqual(eyeo.derive(key, c["keyid"], c["unlock"], salt, c["n"], c["r"], c["p"]),
                             (want_key, want_check))
            self.assertNotEqual(want_key, key)
            self.assertEqual(TestVectors.independent_decrypt(want_key, c["stored"]), c["value"])
            self.assertEqual(eyeo.seal(want_key, c["keyid"], c["value"], nonce=base64.b64decode(c["nonce"])),
                             c["stored"])
            with self.assertRaises(Exception):
                TestVectors.independent_decrypt(key, c["stored"])
            # every input matters
            other = scrypt_independent(key, c["keyid"], c["unlock"] + "x", salt, c["n"], c["r"], c["p"])
            self.assertNotEqual(other[0], want_key)
            self.assertNotEqual(eyeo.derive(key, "zz", c["unlock"], salt, c["n"], c["r"], c["p"])[0], want_key)
            self.assertNotEqual(eyeo.derive(bytes(32), c["keyid"], c["unlock"], salt, c["n"], c["r"], c["p"])[0],
                                want_key)

    def test_derive_refuses_bad_input(self):
        k, s = bytes(32), bytes(16)
        for args in ((k, "ids", "", s, 1 << 14, 8, 1), (k, "ids", "x", bytes(8), 1 << 14, 8, 1),
                     (k, "ids", "x", s, 1000, 8, 1), (k, "ids", "x", s, 1 << 14, 1, 1), (k, "Bad", "x", s, 1 << 14, 8, 1),
                     (b"short", "ids", "x", s, 1 << 14, 8, 1), (k, "ids", b"bytes", s, 1 << 14, 8, 1),
                     (k, "ids", "\udcff", s, 1 << 14, 8, 1)):
            with self.assertRaises(eyeo.EyeoError) as cm:
                eyeo.derive(*args)
            self.assertEqual(cm.exception.code, "usage")


class TestPolicyDocs(PolicyBase):
    def test_help_hint_and_spec_name_the_same_things(self):
        spec = (HERE / "SPEC.md").read_text()
        readme = (HERE / "REFERENCE.md").read_text()      # the README is the introduction; the detail lives here
        top = self.run_eyeo("--help").stdout
        for name in ("EYEO_ACK", "EYEO_UNLOCK", "EYEO_UNLOCK_FILE"):
            for where, text in (("SPEC", spec), ("REFERENCE", readme), ("--help", top), ("hint", eyeo.HINT)):
                self.assertIn(name, text, where)
        for verb in ("reveal", "show", "get", "exec", "rekey", "policy"):
            self.assertIn("--ack", self.run_eyeo(verb, "--help").stdout, verb)
        for verb in ("reveal", "show", "get", "exec", "rekey", "set", "hide", "import", "doctor", "mask", "keygen"):
            self.assertIn("--unlock-file", self.run_eyeo(verb, "--help").stdout, verb)
        kg = " ".join(self.run_eyeo("keygen", "--help").stdout.split())
        for needle in ("--unprotected", "--require", "deliberately weaker", "lose it and the data is lost"):
            self.assertIn(needle, kg)
        hint = " ".join(eyeo.HINT.split())
        for needle in ("Do NOT add --ack or set EYEO_ACK on your own initiative", "never put it on a command line"):
            self.assertIn(needle, hint)
        for needle in ("--unprotected", "eyeo rekey", "eyeo policy"):
            self.assertIn(needle, readme)
            self.assertIn(needle, spec)
        self.assertNotIn("key rotation command", spec.split("Not in v1")[-1])


class TestHelpTexts(Base):
    PROCESS = True

    def test_reveal_help_says_where_the_output_goes_and_what_to_use_instead(self):
        r = self.run_eyeo("reveal", "--help")
        self.assertEqual(r.returncode, 0)
        for needle in ("goes to stdout", "agent", "eyeo ls STORE PATH", "eyeo doctor STORE", "eyeo exec STORE --env VAR=PATH",
                       '"$(eyeo reveal STORE PATH)"'):
            self.assertIn(needle, r.stdout)
        for verb in ("show", "get"):
            h = " ".join(self.run_eyeo(verb, "--help").stdout.split())
            self.assertIn("prints plaintext, same caution as `eyeo reveal`", h)

    def test_bare_eyeo_prints_short_guide_on_stderr(self):
        r = self.run_eyeo()
        self.assertEqual(r.returncode, 2)
        self.assertEqual(r.stdout, "")
        for needle in ("eyeo ls", "eyeo show", "eyeo exec", "eyeo mask", "eyeo reveal", "eyeo --help", "eyeo hint"):
            self.assertIn(needle, r.stderr)
        self.assertLess(len(r.stderr.splitlines()), 20)

    def test_exec_examples_keep_the_variable_away_from_the_calling_shell(self):
        """An example like `eyeo exec ... -- curl "$VAR"` is wrong: the caller's shell expands $VAR
        (to nothing) before eyeo runs. Every exec example that uses a variable must go through sh -c '...'."""
        import importlib
        sys.path.insert(0, str(HERE))
        mod = importlib.import_module("eyeo")
        texts = {"HINT": mod.HINT, "SHORT": mod.SHORT, "README": (HERE / "README.md").read_text(),
                 "REFERENCE": (HERE / "REFERENCE.md").read_text()}
        for name, text in texts.items():
            for line in text.splitlines():
                if "eyeo exec" in line and "$" in line.split("eyeo exec", 1)[1]:
                    self.assertIn("sh -c '", line, f"{name}: {line.strip()}")

    @needs_sh
    def test_the_hint_exec_pattern_works_from_a_real_shell(self):
        self.keygen("house")
        self.ok("set", "house", "ha.password", "tok-EXAMPLE-123")
        cmd = f"""{sys.executable} {EYEO} exec house --env API_KEY=ha.password --no-mask -- sh -c 'printf %s "$API_KEY" | wc -c'"""
        r = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True, env=self._env(None), cwd=str(self.work))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), str(len("tok-EXAMPLE-123")))


class TestJsonBoundary(unittest.TestCase):
    """The library must refuse non-JSON input as EyeoError(usage), file untouched."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._env = dict(os.environ)
        os.environ.update(home_vars(self._tmp.name))
        os.environ["EYEO_PATH"] = self._tmp.name
        os.environ["EYEO_KEY_PATH"] = self._tmp.name
        import importlib
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        self.eyeo = importlib.import_module("eyeo")
        self.eyeo.keygen("jb", dir=self._tmp.name, require=None)
        self.store = self.eyeo.open("jb")
        self.store.set("keep", "plain", hidden=False)
        self.file = Path(self._tmp.name) / "jb.json"
        self.before = self.file.read_bytes()

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._env)
        self._tmp.cleanup()

    def test_non_json_inputs_refused_everywhere(self):
        bad = [float("nan"), float("inf"), float("-inf"), object(), {1: "int key"}, b"bytes", (1, 2),
               {"v": float("nan")}, [{"deep": [object()]}]]
        for value in bad:
            for hidden in (False, True):
                for call in (lambda: self.store.set("x", value, hidden=hidden),
                             lambda: self.store.import_value("x", value, hidden=hidden)):
                    with self.assertRaises(self.eyeo.EyeoError) as cm:
                        call()
                    self.assertEqual(cm.exception.code, "usage")
                    self.assertEqual(cm.exception.exit, 2)
                    self.assertEqual(self.file.read_bytes(), self.before)

    def test_store_file_with_nan_literal_is_not_a_store(self):
        self.file.write_text('{"a": NaN}\n')
        with self.assertRaises(self.eyeo.EyeoError) as cm:
            self.store.show()
        self.assertEqual(cm.exception.code, "not_found")

    def _refused(self, value):
        for hidden in (False, True):
            for call in (lambda: self.store.set("x", value, hidden=hidden),
                         lambda: self.store.import_value("x", value, hidden=hidden)):
                with self.assertRaises(self.eyeo.EyeoError) as cm:
                    call()
                self.assertEqual(cm.exception.code, "usage")
                self.assertEqual(self.file.read_bytes(), self.before)

    def test_cyclic_containers_refused(self):
        """A cycle must be EyeoError(usage), not RecursionError."""
        cyc_list = [1]
        cyc_list.append(cyc_list)
        cyc_dict = {"a": 1}
        cyc_dict["self"] = cyc_dict
        indirect = {"l": []}
        indirect["l"].append({"back": indirect})
        for value in (cyc_list, cyc_dict, indirect, {"wrap": [cyc_list]}):
            self._refused(value)

    def test_too_deep_refused_on_input_and_on_read(self):
        deep = []
        for _ in range(self.eyeo.MAX_DEPTH + 5):
            deep = [deep]
        self._refused(deep)
        very_deep = []
        for _ in range(100000):
            very_deep = [very_deep]
        self._refused(very_deep)
        for n in (self.eyeo.MAX_DEPTH + 5, 100000):
            self.file.write_text("[" * n + "]" * n + "\n")
            with self.assertRaises(self.eyeo.EyeoError) as cm:
                self.store.show()
            self.assertEqual(cm.exception.code, "not_found")

    def test_shared_acyclic_and_max_depth_accepted(self):
        shared = {"k": [1, 2]}
        value = {"a": shared, "b": shared, "c": [shared, shared]}
        self.store.set("s", value, hidden=False)
        self.store.set("h", value, hidden=True)
        self.assertEqual(self.store.reveal("h"), value)
        self.assertEqual(self.store.show("s"), value)
        ok = "leaf"
        for _ in range(self.eyeo.MAX_DEPTH - 2):   # + the store's own top level and key stay within the limit
            ok = [ok]
        self.store.set("d", ok, hidden=True)
        self.assertEqual(self.store.reveal("d"), ok)

    def test_write_never_produces_a_store_too_deep_to_read(self):
        half = "leaf"
        for _ in range(60):
            half = [half]
        path = ".".join(f"k{i}" for i in range(60))
        for hidden_value in (False,):
            with self.assertRaises(self.eyeo.EyeoError) as cm:
                self.store.set(path, half, hidden=hidden_value)
            self.assertEqual(cm.exception.code, "usage")
            self.assertEqual(self.file.read_bytes(), self.before)
        self.store.set(path, half, hidden=True)      # sealed as one string: the document stays shallow
        self.assertEqual(self.store.reveal(path), half)

    def test_finite_numbers_still_fine(self):
        self.store.set("n", 1.5, hidden=False)
        self.store.set("h", {"a": [1, 2.25, True, None]}, hidden=True)
        self.assertEqual(self.store.reveal("h"), {"a": [1, 2.25, True, None]})
        json.loads(self.file.read_text())



# ---------------------------------------------------------------------------------------
class TestExecPortable(Base):
    """`exec` with a child that exists on every platform (this Python), so the pipes, the masking
    threads and the exit code are tested on Windows too. TestExec says the same with a POSIX shell."""

    def setUp(self):
        super().setUp()
        self.fresh()
        self.ok("set", "house", "ha.password", SECRET)
        self.ok("set", "house", "cfg", '{"a":"b","n":[1,2]}', "--json")
        self.ok("set", "house", "short", "ab")
        self.ok("set", "house", "open", "plain-value-1234", "--plain")

    def py(self, code, *envs, extra=(), stdin=None, env=None):
        return self.run_eyeo("exec", "house", *[x for e in envs for x in ("--env", e)], *extra, "--", *child(code),
                             stdin=stdin, env=env)

    def test_env_injection(self):
        r = self.py("put(str(len(os.environ['PW'])))", "PW=ha.password")
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, str(len(SECRET)), NOTICE))
        r = self.py("put(os.environ['PW'])", "PW=ha.password", extra=["--no-mask"])
        self.assertEqual(r.stdout, SECRET)
        r = self.py("put(os.environ['CFG'])", "CFG=cfg", extra=["--no-mask"])          # non-strings: compact JSON
        self.assertEqual(r.stdout, '{"a":"b","n":[1,2]}')
        r = self.py("put(os.environ['A'] + ':' + os.environ['B'])", "A=ha.password", "B=open", extra=["--no-mask"])
        self.assertEqual(r.stdout, f"{SECRET}:plain-value-1234")
        r = self.py("put(os.environ['KEEP'])", "X=open", env={"KEEP": "kept"})
        self.assertEqual(r.stdout, "kept", "the rest of the environment is inherited")

    def test_exit_code_passes_through(self):
        for code in (0, 1, 7, 42):
            self.assertEqual(self.py(f"sys.exit({code})", "PW=ha.password").returncode, code)
            self.assertEqual(self.py(f"sys.exit({code})", "PW=ha.password", extra=["--no-mask"]).returncode, code)

    def test_masking_on_stdout_and_stderr(self):
        code = ("pw = os.environ['PW']; put('key=' + pw + '\\n'); put('err=' + pw + '\\n', sys.stderr); "
                "put('twice ' + pw + ' ' + pw + '\\n'); put('no newline at end ' + pw)")
        r = self.py(code, "PW=ha.password")
        self.assertEqual(r.stdout, "key=[hidden:ha.password]\ntwice [hidden:ha.password] [hidden:ha.password]\n"
                                   "no newline at end [hidden:ha.password]")
        self.assertEqual(r.stderr, NOTICE + "err=[hidden:ha.password]\n")
        r = self.py(code, "PW=ha.password", extra=["--no-mask"])
        self.assertIn(SECRET, r.stdout)
        self.assertEqual(r.stderr, NOTICE + f"err={SECRET}\n")

    def test_masking_rules(self):
        self.assertEqual(self.py("put(os.environ['S'])", "S=short").stdout, "ab")       # shorter than 3: not masked
        self.assertEqual(self.py("put(os.environ['C'])", "C=cfg").stdout, "[hidden:cfg]")
        self.ok("set", "house", "p1", "abcd")
        self.ok("set", "house", "p2", "abcdef")
        self.assertEqual(self.py("put('abcdef abcd')", "A=p1", "B=p2").stdout, "[hidden:p2] [hidden:p1]")
        r = self.py("put('a line that ends the Windows way: ' + os.environ['PW'] + '\\r\\n')", "PW=ha.password")
        self.assertEqual(r.stdout, "a line that ends the Windows way: [hidden:ha.password]\r\n")

    def test_stdin_is_inherited_and_exec_adds_nothing(self):
        r = self.py("put(sys.stdin.buffer.read().decode('utf-8'))", "PW=ha.password", stdin="hello from stdin\n")
        self.assertEqual((r.stdout, r.stderr), ("hello from stdin\n", NOTICE))
        r = self.py("pass", "PW=ha.password")
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "", NOTICE))

    def test_a_command_that_cannot_be_started_is_exit_3(self):
        self.fails(3, "not_found", "exec", "house", "--env", "A=open", "--", str(self.root / "no-such-program"))

    @unittest.skipUnless(WINDOWS, "environment variable names ignore case only on Windows")
    def test_windows_variable_names_ignore_case(self):
        self.fails(2, "usage", "exec", "house", "--env", "pw=open", "--env", "PW=open", "--", *child("pass"))
        r = self.py("put(os.environ['KEEP'])", "keep=open", extra=["--no-mask"], env={"KEEP": "inherited"})
        self.assertEqual(r.stdout, "plain-value-1234", "the injected value wins over an inherited one")


class FakeMsvcrt:
    """msvcrt.locking as _lock_msvcrt uses it. `busy` tries are refused the way Windows refuses a
    byte somebody else has locked."""
    LK_UNLCK, LK_NBLCK = 0, 2

    def __init__(self, busy=0, error=None):
        self.busy, self.error, self.calls = busy, error, []

    def locking(self, fd, mode, nbytes):
        self.calls.append((mode, nbytes, os.lseek(fd, 0, os.SEEK_CUR)))
        if mode == self.LK_NBLCK:
            if self.error is not None:
                raise self.error
            if self.busy:
                self.busy -= 1
                raise OSError(13, "Permission denied")


# A process that takes the store lock the Windows way. The byte-range lock itself is played by a
# POSIX record lock; everything around it (ask, wait, ask again, unlock) is eyeo's own code.
MSVCRT_WORKER = """
import errno, fcntl, sys, time
sys.path.insert(0, sys.argv[1])
import eyeo


class Msvcrt:
    LK_UNLCK, LK_NBLCK = 0, 2

    @staticmethod
    def locking(fd, mode, nbytes):
        if mode == Msvcrt.LK_UNLCK:
            fcntl.lockf(fd, fcntl.LOCK_UN, nbytes)
            return
        try:
            fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB, nbytes)
        except OSError:
            raise OSError(errno.EACCES, "Permission denied") from None


write = eyeo._write_store


def slow_write(real, doc):      # keep the lock long enough that every other process meets it
    time.sleep(0.03)
    write(real, doc)


eyeo.msvcrt, eyeo._LOCKING, eyeo._write_store = Msvcrt, sys.argv[2], slow_write
eyeo.open("house").set(sys.argv[3], sys.argv[4], hidden=False)
"""


class TestPlatform(Base):
    """What differs between Linux, macOS and Windows (SPEC 10). The Windows branches are run here on
    whatever system this is, by switching eyeo's platform flags; the real thing is the CI's job."""

    def windows(self):
        """From here to the end of the test, eyeo takes its Windows branches. The library's Windows
        notice is not shown to whoever runs the tests; the tests about it catch it (notices())."""
        for name, value in (("_WINDOWS", True), ("PATHSEP", ";")):
            patcher = mock.patch.object(eyeo, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        quiet = warnings.catch_warnings()
        quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)
        warnings.simplefilter("ignore", eyeo.AccessNotCheckedWarning)

    # -- lists in environment variables ------------------------------------------------------
    def test_list_separator_is_the_platforms(self):
        self.assertEqual(eyeo.PATHSEP, os.pathsep)
        with mock.patch.dict(os.environ, {"EYEO_PATH": f"{self.root}{os.pathsep}{self.work}"}):
            self.assertEqual(eyeo.search_dirs(), [self.root, self.work])

    def test_windows_lists_use_semicolons_so_drive_letters_survive(self):
        self.windows()
        with mock.patch.dict(os.environ, {"EYEO_PATH": r"C:\Users\me\stores;D:\more",
                                          "EYEO_KEY_PATH": r"C:\Users\me\keys"}):
            self.assertEqual([str(d) for d in eyeo.search_dirs()], [r"C:\Users\me\stores", r"D:\more"])
            self.assertEqual([str(d) for d in eyeo.key_dirs("x")], [r"C:\Users\me\keys"])
        for bad in (r"C:\a;", r";C:\a", r"C:\a;;D:\b"):
            with mock.patch.dict(os.environ, {"EYEO_PATH": bad}):
                with self.assertRaises(eyeo.EyeoError) as cm:
                    eyeo.search_dirs()
                self.assertEqual(cm.exception.code, "usage")

    def test_windows_unlock_file_entries_may_hold_a_colon(self):
        files = eyeo._parse_unlock_files(r"ids=C:\Users\me\ids.txt;two=D:\u=2.txt".split(";"), "$EYEO_UNLOCK_FILE")
        self.assertEqual({k: v.path for k, v in files.items()}, {"ids": r"C:\Users\me\ids.txt", "two": r"D:\u=2.txt"})
        # end to end, with a directory whose name has a colon in it standing in for the drive
        drive = self.root / ("C_" if WINDOWS else "C:")
        drive.mkdir()
        f1, f2 = drive / "ids.txt", drive / "two.txt"
        f1.write_bytes((UNLOCK + "\n").encode())
        f2.write_bytes(b"second string EXAMPLE\n")
        os.chmod(f1, 0o600)
        os.chmod(f2, 0o600)
        self.windows()
        with mock.patch.dict(os.environ, {"EYEO_UNLOCK_FILE": f"ids={f1};two={f2}"}):
            eyeo.keygen("ids")
            eyeo.keygen("two")
            store = eyeo.open("ids")
            store.set("a", SECRET)
            store.set("b", "under two", key="two")
            self.assertEqual(store.reveal(""), {"a": SECRET, "b": "under two"})
        self.assertEqual(eyeo.open("ids", unlock={"ids": UNLOCK, "two": "second string EXAMPLE"}).reveal("a"), SECRET)

    # -- what counts as a path ---------------------------------------------------------------
    def test_store_argument_path_or_name(self):
        for s in ("a/b", "./x.json", "/abs/x.json"):
            self.assertTrue(eyeo._is_path(s), s)
        for s in ("house", "house.json", "a.b-c_d"):
            self.assertFalse(eyeo._is_path(s), s)
        if not WINDOWS:     # on POSIX a backslash and a colon are ordinary characters of a name
            self.assertFalse(eyeo._is_path("a\\b"))
            self.assertFalse(eyeo._is_path("a:b"))
        self.windows()
        for s in (r"C:\Users\me\s.json", r"sub\s.json", r".\s.json", "C:s.json", "s.json:stream", "a/b"):
            self.assertTrue(eyeo._is_path(s), s)
        self.assertFalse(eyeo._is_path("house"))

    # -- the store lock ----------------------------------------------------------------------
    def test_locking_is_what_the_platform_has(self):
        self.assertEqual(eyeo._LOCKING, "msvcrt" if WINDOWS else "flock")

    def lock_fd(self):
        fd = os.open(str(self.root / "lockfile"), os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(os.close, fd)
        return fd

    def test_windows_lock_waits_until_the_holder_lets_go(self):
        fake, naps, fd = FakeMsvcrt(busy=3), [], self.lock_fd()
        os.lseek(fd, 7, os.SEEK_SET)        # wherever the descriptor stands, byte 0 is the one locked
        with mock.patch.object(eyeo, "msvcrt", fake):
            eyeo._lock_msvcrt(fd, sleep=naps.append)
            self.assertEqual(fake.calls, [(fake.LK_NBLCK, 1, 0)] * 4)
            self.assertEqual(naps, [eyeo._LOCK_POLL] * 3)
            eyeo._unlock_msvcrt(fd)
            self.assertEqual(fake.calls[-1], (fake.LK_UNLCK, 1, 0))

    def test_windows_lock_failure_is_an_error_not_an_unlocked_write(self):
        fake = FakeMsvcrt(error=OSError(9, "Bad file descriptor"))
        with mock.patch.object(eyeo, "msvcrt", fake), mock.patch.object(eyeo, "_LOCKING", "msvcrt"):
            with self.assertRaises(eyeo.EyeoError) as cm:
                eyeo.open("house").set("a", "x", hidden=False)
            self.assertEqual(cm.exception.code, "blocked")
        self.assertFalse(self.store_file().exists())
        with mock.patch.object(eyeo, "_LOCKING", None):
            with self.assertRaises(eyeo.EyeoError) as cm:
                eyeo.open("house").set("a", "x", hidden=False)
            self.assertEqual(cm.exception.code, "blocked")
        self.assertFalse(self.store_file().exists())

    def test_windows_lock_is_taken_and_released_around_a_write(self):
        fake = FakeMsvcrt()
        with mock.patch.object(eyeo, "msvcrt", fake), mock.patch.object(eyeo, "_LOCKING", "msvcrt"):
            store = eyeo.open("house")
            store.set("a", "x", hidden=False)
            self.assertEqual([c[0] for c in fake.calls], [fake.LK_NBLCK, fake.LK_UNLCK])
            with self.assertRaises(eyeo.EyeoError):
                store.set("a..b", "x", hidden=False)        # fails before the lock
            with self.assertRaises(eyeo.EyeoError):
                store.delete("nope")                        # fails inside it: still released
            self.assertEqual([c[0] for c in fake.calls], [fake.LK_NBLCK, fake.LK_UNLCK] * 2)

    @unittest.skipIf(WINDOWS, "plays the Windows lock with a POSIX record lock; on Windows TestConcurrency uses the real one")
    def test_windows_lock_path_loses_nothing_between_processes(self):
        worker = self.root / "worker.py"
        worker.write_text(MSVCRT_WORKER)
        n = 12
        procs = [subprocess.Popen([sys.executable, str(worker), str(HERE), "msvcrt", f"k{i}", f"v{i}"], cwd=str(self.work),
                                  env=self._env(None), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                 for i in range(n)]
        outs = [p.communicate() for p in procs]
        self.assertEqual([p.returncode for p in procs], [0] * n, outs)
        self.assertEqual(self.read_store(), {f"k{i}": f"v{i}" for i in range(n)})

    # -- creating a key file without ever replacing one ---------------------------------------
    def test_windows_key_creation_uses_rename_and_never_replaces(self):
        self.windows()
        self.keys.mkdir(parents=True)
        target = self.keys / "k.key"
        with mock.patch("os.link", side_effect=AssertionError("no hard link on Windows")), \
                mock.patch("os.rename", wraps=os.rename) as rename:
            self.assertTrue(eyeo._create_private(target, b"one"))
            self.assertEqual(rename.call_count, 1)
        self.assertEqual(target.read_bytes(), b"one")
        # Windows refuses a rename onto an existing name; eyeo must take that as "exists" and keep the file
        with mock.patch("os.rename", side_effect=FileExistsError(17, "File exists")):
            self.assertFalse(eyeo._create_private(target, b"two"))
        self.assertEqual(target.read_bytes(), b"one")
        self.assertEqual([f.name for f in self.keys.iterdir()], ["k.key"], "no temp file left behind")
        with self.assertRaises(eyeo.EyeoError) as cm:
            eyeo.keygen("k", require=None)
        self.assertEqual(cm.exception.code, "blocked")

    @posix_modes
    def test_no_hard_links_means_no_key_not_a_weaker_way(self):
        with mock.patch("os.link", side_effect=PermissionError(1, "Operation not permitted")), \
                mock.patch("os.rename", side_effect=AssertionError("rename would replace")), \
                mock.patch("os.replace", side_effect=AssertionError("replace would replace")):
            with self.assertRaises(eyeo.EyeoError) as cm:
                eyeo.keygen("k", require=None)
        self.assertEqual(cm.exception.code, "blocked")
        self.assertEqual(list(self.keys.iterdir()), [], "no key file, no temp file")

    # -- replacing a file somebody has open -------------------------------------------------
    def test_windows_replace_waits_for_a_file_another_program_has_open(self):
        self.windows()
        src, dst = self.root / "new", self.root / "old"
        src.write_text("new")
        dst.write_text("old")
        real, naps, failures = os.replace, [], [PermissionError(13, "Access is denied")] * 3

        def flaky(a, b):
            if failures:
                raise failures.pop()
            real(a, b)
        with mock.patch("os.replace", side_effect=flaky):
            eyeo._replace(src, dst, sleep=naps.append)
        self.assertEqual((dst.read_text(), src.exists(), naps), ("new", False, [eyeo._REPLACE_WAIT] * 3))

    def test_windows_replace_gives_up_and_leaves_the_store_alone(self):
        store = eyeo.open("house")
        store.set("a", "one", hidden=False)
        before = store.file.read_bytes()
        self.windows()
        with mock.patch("os.replace", side_effect=PermissionError(13, "Access is denied")) as replace, \
                mock.patch.object(eyeo, "_REPLACE_TRIES", 3), mock.patch.object(eyeo, "_REPLACE_WAIT", 0):
            with self.assertRaises(eyeo.EyeoError) as cm:
                store.set("b", "two", hidden=False)
            self.assertEqual(replace.call_count, 3)
        self.assertEqual((cm.exception.code, cm.exception.exit), ("blocked", 5))
        self.assertIn("untouched", cm.exception.message)
        self.assertEqual(store.file.read_bytes(), before)
        self.assertEqual(sorted(f.name for f in self.cfg.iterdir()), [".house.json.lock", "house.json"])

    @posix_modes
    def test_posix_replace_is_one_call(self):
        with mock.patch("os.replace", side_effect=PermissionError(13, "Permission denied")) as replace:
            with self.assertRaises(PermissionError):
                eyeo._replace("a", "b", sleep=lambda s: self.fail("no waiting on POSIX"))
        self.assertEqual(replace.call_count, 1)

    # -- modes -------------------------------------------------------------------------------
    def test_windows_has_no_modes_to_check_keep_or_report(self):
        eyeo.keygen("house", require=None)
        store = eyeo.open("house")
        store.set("a", SECRET)
        os.chmod(self.keys / "house.key", 0o644)
        unlock = self.root / "u.txt"
        unlock.write_bytes(b"some string EXAMPLE\n")
        os.chmod(unlock, 0o644)
        self.windows()
        never = AssertionError("a POSIX-only call on the Windows path")
        with mock.patch("os.fchmod", side_effect=never, create=True), \
                mock.patch("os.fchown", side_effect=never, create=True), \
                mock.patch.object(eyeo, "warn", side_effect=AssertionError("no mode warning on Windows")), \
                self.notices() as seen:
            self.assertEqual(store.reveal("a"), SECRET)
            store.set("b", "two")                               # an existing file is rewritten
            eyeo.open("fresh").set("k", "v", hidden=False)      # and a new one created
            self.assertEqual(eyeo.read_unlock_file(unlock), "some string EXAMPLE")
            rep = store.doctor()
        self.assertIsNone(rep["mode"])
        self.assertIs(rep["permissions_checked"], False)
        self.assertIsNone(rep["keys"][0]["mode"])
        self.assertEqual(rep["hidden"]["verified"], 2)
        self.assertTrue(seen, "what is not checked is said, not passed over (SPEC 10.6)")

    # -- saying so: the notice where a mode would have been set or checked (SPEC 10.6) -------------
    @contextlib.contextmanager
    def notices(self, action="always"):
        """The AccessNotCheckedWarnings issued inside the block, under the warning filter `action`."""
        with warnings.catch_warnings(record=True) as got:
            warnings.simplefilter(action)
            seen = []
            yield seen
            seen.extend(w for w in got if issubclass(w.category, eyeo.AccessNotCheckedWarning))

    def test_windows_notice_text(self):
        text = eyeo._ACCESS_NOTICE
        self.assertTrue(text.isascii())
        self.assertNotIn("\n", text)
        for needed in ("Windows", "key files", "unlock files", "reveal --out", "other accounts",
                       "access control list (ACL)"):
            self.assertIn(needed, text)
        self.assertTrue(issubclass(eyeo.AccessNotCheckedWarning, UserWarning))

    def test_windows_library_warns_where_posix_would_set_or_check_a_mode(self):
        unlock = self.root / "u.txt"
        unlock.write_bytes((UNLOCK + "\n").encode())
        self.windows()
        with self.notices() as seen:
            eyeo.keygen("plain", require=None)              # a key file created
        self.assertEqual(len(seen), 1, "keygen")
        with self.notices() as seen:
            self.assertEqual(eyeo.read_unlock_file(unlock), UNLOCK)     # an unlock file read
        self.assertEqual(len(seen), 1, "read_unlock_file")
        with self.notices() as seen:
            self.assertEqual(eyeo.key_policy("plain")["require"], None)  # a key file loaded
        self.assertEqual(len(seen), 1, "key_policy")
        for w in seen:
            self.assertEqual(str(w.message), eyeo._ACCESS_NOTICE)
            self.assertEqual(Path(w.filename).name, "eyeo.py", "issued from one place in eyeo.py")
        store = eyeo.open("plain")
        with self.notices() as seen:
            store.set("a", SECRET)
            self.assertEqual(store.reveal("a"), SECRET)
        self.assertEqual(len(seen), 2, "every key file load issues it; the filter decides what is shown")
        # Python's default filter: once, however often a key file or an unlock file is met
        with self.notices("default") as seen:
            eyeo.keygen("ids", unlock={"ids": UNLOCK})
            with mock.patch.dict(os.environ, {"EYEO_UNLOCK_FILE": f"ids={unlock}"}):
                ids = eyeo.open("ids")
                ids.set("a", SECRET)
                self.assertEqual(ids.reveal("a"), SECRET)
            store.doctor()
            eyeo.read_unlock_file(unlock)
        self.assertEqual(len(seen), 1)
        # the caller's filters apply, as to any warning
        with self.notices("ignore") as seen:
            self.assertEqual(store.reveal("a"), SECRET)
        self.assertEqual(seen, [])
        with warnings.catch_warnings():
            warnings.simplefilter("error", eyeo.AccessNotCheckedWarning)
            with self.assertRaises(eyeo.AccessNotCheckedWarning):
                store.reveal("a")
        # where nothing has a mode to set or check, nothing is said
        with self.notices() as seen:
            self.assertEqual(store.show(), {"a": "eyeo:hidden"})
            self.assertEqual(store.ls()[0]["path"], "a")
            store.set("p", "plain", hidden=False)
            store.delete("p")
            bare = eyeo.open("nothing-hidden")
            bare.set("p", "plain", hidden=False)
            rep = bare.doctor()                             # no key to load: the report alone says it
        self.assertEqual(seen, [])
        self.assertEqual((rep["keys"], rep["permissions_checked"]), ([], False))

    def test_windows_cli_says_it_once_on_stderr_and_never_in_the_data(self):
        self.windows()
        f = self.root / "u.txt"
        f.write_bytes((UNLOCK + "\n").encode())
        r = self.ok("keygen", "ids", "--unlock-file", f"ids={f}")       # an unlock file read AND a key file made
        self.assertEqual(r.stderr, NOTICE_LINE, "once per run")
        self.assertEqual(json.loads(r.stdout)["require"], "secret")
        u = ["--unlock-file", f"ids={f}"]
        self.assertEqual(self.ok("set", "ids", "q", "plain", "--plain").stderr, "")    # no key needed: nothing said
        for args in (("set", "ids", "a", SECRET, *u), ("hide", "ids", "q", *u), ("reveal", "ids", "a", *u),
                     ("show", "ids", "--values", "reveal", *u), ("get", "ids", "a", "--values", "reveal", *u),
                     ("import", "ids", "c", "--stdin", *u), ("policy", "ids"), ("doctor", "ids", *u)):
            r = self.ok(*args, stdin='{"x": "y"}' if "import" in args else None)
            self.assertEqual(r.stderr, NOTICE_LINE, args)
            self.assertNotIn(eyeo._ACCESS_NOTICE, r.stdout, args)
        self.assertEqual(self.ok("reveal", "ids", "a", *u).stdout, SECRET + "\n")
        r = self.ok("mask", "ids", "a", *u, stdin=f"x {SECRET} y\n")
        self.assertEqual((r.stdout, r.stderr), ("x [hidden:a] y\n", NOTICE_LINE))
        # doctor says it in its own data, in every format
        rep = json.loads(self.ok("doctor", "ids", *u).stdout)
        self.assertEqual(list(rep)[:4], ["store", "file", "mode", "permissions_checked"])
        self.assertEqual((rep["mode"], rep["permissions_checked"], rep["keys"][0]["mode"]), (None, False, None))
        self.assertIn("permissions_checked: false", self.ok("--format", "text", "doctor", "ids", *u).stdout)
        if HAVE_YAML:
            self.assertIn("permissions_checked: false", self.ok("--format", "yaml", "doctor", "ids", *u).stdout)
        # a failure is still the one error object, the notice beside it on stderr
        self.fails(4, "crypto", "reveal", "ids", "a", env={"EYEO_UNLOCK": "ids=wrong EXAMPLE"})
        # no key file, no unlock file: nothing to say
        for args in (("ls", "ids"), ("show", "ids"), ("show", "ids", "--values", "raw"), ("del", "ids", "c", "--force"),
                     ("set", "ids", "p", "plain", "--plain"), ("hint",)):
            self.assertEqual(self.ok(*args).stderr, "", args)
        # the Python running eyeo may ignore warnings or make them errors: the CLI still says it, once, and works
        for action in ("ignore", "error"):
            with warnings.catch_warnings():
                warnings.simplefilter(action, eyeo.AccessNotCheckedWarning)
                r = self.ok("reveal", "ids", "a", *u)
            self.assertEqual((r.stdout, r.stderr), (SECRET + "\n", NOTICE_LINE), action)

    def test_windows_reveal_out_says_it_on_stderr_not_in_the_file(self):
        self.windows()
        self.ok("set", "house", "p", "plain value", "--plain")
        out = self.root / "out.txt"
        r = self.ok("reveal", "house", "p")                         # a plain value: no key, no file, nothing to say
        self.assertEqual((r.stdout, r.stderr), ("plain value\n", ""))
        r = self.ok("reveal", "house", "p", "--out", str(out))      # the same, written to a file: said, once
        self.assertEqual((r.stdout, r.stderr), ("", NOTICE_LINE))
        self.assertEqual(out.read_bytes(), b"plain value\n", "the notice is not in the file")
        self.keygen("house")
        self.ok("set", "house", "pw", SECRET)
        r = self.ok("reveal", "house", "pw", "--out", str(out))     # key file loaded AND file written: still once
        self.assertEqual((r.stdout, r.stderr), ("", NOTICE_LINE))
        self.assertEqual(out.read_bytes(), (SECRET + "\n").encode())
        with self.notices() as seen:                                # the writer itself, without the CLI around it
            eyeo._write_private(out, b"x")
        self.assertEqual(len(seen), 1)
        self.fails(3, "not_found", "reveal", "house", "nope", "--out", str(out))   # nothing written ...
        r = self.run_eyeo("reveal", "house", "nope", "--out", str(out))
        self.assertNotIn(eyeo._ACCESS_NOTICE, r.stderr, "... nothing said")
        self.assertEqual(out.read_bytes(), b"x")

    @posix_modes
    def test_posix_reveal_out_says_nothing(self):
        self.ok("set", "house", "p", "plain value", "--plain")
        out = self.root / "out.txt"
        r = self.ok("reveal", "house", "p", "--out", str(out))
        self.assertEqual((r.stdout, r.stderr), ("", ""))
        self.assert_mode(out, 0o600)

    def test_windows_exec_says_it_before_the_child_and_leaves_the_child_alone(self):
        """A real process: the child writes to the real descriptors."""
        self.keygen("house")
        self.ok("set", "house", "pw", SECRET)

        def run(*args):
            r = subprocess.run([sys.executable, "-c", _WINDOWS_CLI, *args], cwd=str(self.work), capture_output=True,
                               env=self._env(None))
            return r.returncode, r.stdout.decode("utf-8"), r.stderr.decode("utf-8")
        code = "pw = os.environ['PW']; put('out=' + pw + '\\n'); put('err=' + pw + '\\n', sys.stderr); sys.exit(7)"
        self.assertEqual(run("exec", "house", "--env", "PW=pw", "--", *child(code)),
                         (7, "out=[hidden:pw]\n", NOTICE_LINE + "err=[hidden:pw]\n"))
        self.assertEqual(run("exec", "house", "--env", "PW=pw", "--no-mask", "--", *child(code)),
                         (7, f"out={SECRET}\n", NOTICE_LINE + f"err={SECRET}\n"))

    @posix_modes
    def test_posix_has_no_notice(self):
        with self.notices() as seen:
            eyeo.keygen("house", require=None)
            store = eyeo.open("house")
            store.set("a", SECRET)
            self.assertEqual(store.reveal("a"), SECRET)
            rep = store.doctor()
            f = self.root / "u.txt"
            f.write_text(UNLOCK)
            os.chmod(f, 0o600)
            eyeo.read_unlock_file(f)
        self.assertEqual(seen, [])
        self.assertNotIn("permissions_checked", rep)
        self.assertEqual(self.ok("reveal", "house", "a").stderr, "")

    # -- line endings ------------------------------------------------------------------------
    def test_one_line_ending_is_dropped_whichever_kind(self):
        for text, want in (("abc", "abc"), ("abc\n", "abc"), ("abc\r\n", "abc"), ("abc\n\n", "abc\n"),
                           ("abc\r\n\r\n", "abc\r\n"), ("abc\r", "abc\r"), ("abc\n\r", "abc\n\r"), ("\r\n", ""), ("", "")):
            self.assertEqual(eyeo._chomp(text), want, repr(text))

    def test_piped_value_and_unlock_file_with_windows_line_ending(self):
        self.fresh()
        r = self.run_bytes("set", "house", "a", "-", stdin=SECRET.encode() + b"\r\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.ok("reveal", "house", "a").stdout, SECRET + "\n")
        f = self.root / "u.txt"
        f.write_bytes(UNLOCK.encode() + b"\r\n")
        os.chmod(f, 0o600)
        self.okj("keygen", "ids", "--unlock-file", f"ids={f}")
        self.ok("set", "ids", "a", SECRET, env={"EYEO_UNLOCK": "ids=" + UNLOCK})      # the same string, no "\r" in it
        f.write_bytes(UNLOCK.encode() + b"\n")
        self.assertEqual(self.ok("reveal", "ids", "a", "--unlock-file", f"ids={f}").stdout, SECRET + "\n")
        f.write_bytes(UNLOCK.encode() + b"\r\n\r\n")                                    # only ONE is dropped
        self.fails(4, "crypto", "reveal", "ids", "a", "--unlock-file", f"ids={f}")

    # -- where things live -------------------------------------------------------------------
    def test_config_dir_is_the_same_on_every_platform(self):
        self.assertEqual(eyeo.config_dir(), self.home / ".config" / "eyeo")
        self.assertEqual(Path(self.okj("keygen", "house", "--unprotected")["file"]), self.keys / "house.key")


class TestVersion(Base):
    PROCESS = True

    def test_one_version_everywhere(self):
        self.assertRegex(eyeo.__version__, r"^\d+\.\d+\.\d+$")
        r = self.ok("--version")
        self.assertEqual((r.stdout.strip(), r.stderr), (f"eyeo {eyeo.__version__}", ""))
        pyproject = (HERE / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('version = {attr = "eyeo.__version__"}', pyproject)
        self.assertNotRegex(pyproject, r'(?m)^version\s*=\s*"', "the version is written in eyeo.py only")


if __name__ == "__main__":
    unittest.main(verbosity=1)
