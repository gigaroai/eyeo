# eyeo -- specification (v1)

This file is the contract. Code, tests and ports in other languages follow it; where code and
this file disagree, one of them has a bug.

eyeo runs on Linux, macOS and Windows. Sections 1 to 9 describe it once; where a platform differs,
the text says so and section 10 has the whole list.

## 1. Purpose

Keep individual sensitive values out of places where they get read by accident -- above all out
of an AI agent's context -- while the file that holds them stays an ordinary document that any
program can parse.

- A *hidden* value is one string in the document. Everything else is plain data.
- Reading never shows a hidden value unless the caller says `reveal`: the verb `reveal`, or
  `--values reveal` on `show` / `get`. Nothing else prints plaintext. The help for both says where
  that output goes and what to use instead (`ls`/`doctor` to check, `exec` to use).
- The preferred way to *use* a value is to hand it to a program (`exec`, the library) or to
  filter it out of text (`mask`), not to print it.
- It is hygiene, not access control: whoever can read the key file can decrypt -- together with
  the unlock string, where the key's policy requires one (section 9).
- Scope: eyeo's job is to hide keyed values inside structured config and data files. It is NOT a
  scrubber for unstructured text. `mask` is a basic convenience filter (literal values, `exact` or
  `substr`); anything smarter -- patterns, name variants, verification that nothing got through --
  is the caller's to add: by extending the library (subclass `Store`, wrap or replace `mask`) or
  with a separate tool that keeps its rules in an eyeo store and reads them through the library.

## 2. Value format

    eyeo:<payload>

That is the only form. `payload` is base64url (RFC 4648 section 5, alphabet `A-Za-z0-9-_`), NO
padding, of these bytes:

    version(1) || keyid_length(1) || keyid || nonce(12) || ciphertext || tag(16)

- `version`: `0x01`. It fixes this layout. A future layout gets a new version byte.
- `keyid`: names the key, ASCII, `[a-z0-9][a-z0-9._-]{0,31}`; `keyid_length` is 1..32.
- The cipher is the one the key file declares (`algo`); `aes256gcm` is the only one today. The
  value does not name it.
- Plaintext: the UTF-8 bytes of the compact JSON encoding of the value
  (`json.dumps(v, separators=(",", ":"), ensure_ascii=False)`). So a hidden value keeps its
  type: string, number, boolean, null, array, object.
- Associated data (AAD) for AES-GCM: the ASCII bytes `eyeo:` followed by the header bytes
  `version || keyid_length || keyid`. So version and key id are authenticated. A value is NOT
  bound to its path or file: it can be moved or copied and still decrypts.
- Nonce: 12 random bytes per encryption.
- The whole value uses only `A-Za-z0-9:_-`, so it needs no quoting in JSON, YAML (block and
  flow), .env, INI, shell words and URLs.

Rules that hold for every version, forever:

- R1. ANY string that starts with `eyeo:` is an eyeo value. Nothing else is.
- R2. An eyeo value this copy cannot read (payload not base64url, unknown version byte, bad
  keyid length or characters, too short for header + nonce + tag) is an ERROR (exit 4) wherever
  its content is needed. It is never treated as plain text, never hidden a second time, and
  never replaced or deleted without `--force`. (`hide` over a container skips it: that changes
  nothing.)
- R3. Bytes taken from a value's header are untrusted. Error messages and listings may name a
  keyid only if it matches the keyid pattern above; otherwise it is left out.

### 2.1 Escape

A plain string that itself begins with `eyeo:` is stored as `eyeo::` followed by the literal:

    stored  "eyeo::eyeo:is a tool"      means the plain string  "eyeo:is a tool"

- `eyeo::` (empty version field) is the escape marker. Exactly one `eyeo::` prefix is removed.
- `set --plain`, `import --plain` and the library add the escape automatically; `show`, `get`,
  `reveal` and the library remove it. In `--values raw` it is shown as stored.
- An escaped value is plain: `ls` reports `"hidden": false`.
- A program that does not know eyeo sees the escaped form. That cannot be helped.

### 2.2 Masked token

Where a hidden value is shown masked, it is the fixed string `eyeo:hidden`. It is recognised by exact comparison before any
decoding (and would not decode to a known version anyway), so masked output fed back into a store is rejected (`set`/`import` refuse
any incoming string equal to `eyeo:hidden`, exit 2).

## 3. Keys

Key file: JSON object, mode 0600 (modes are POSIX; for Windows see section 10):

    {"id": "house", "algo": "aes256gcm", "key": "<standard base64 of 32 bytes>", "created": "2026-12-01",
     "policy": {"reveal": {"require": "secret", ...}}}

- `policy` is optional and described in section 9. A key file without it behaves exactly as it
  did before policies existed: the key file alone decrypts, nothing is asked, nothing is warned.
- File name: `<keyid>.key`. The `id` field must equal the file name's stem (else exit 4).
- `algo` must be one this copy knows (else exit 4). It decides the cipher for every value that
  names this key.
- Lookup for keyid K, first hit wins: each directory in `$EYEO_KEY_PATH` (a list separated by `:`,
  on Windows by `;`) if that variable is set (and then ONLY those); otherwise `~/.config/eyeo/keys/`,
  then the directory of the store file (real path).
- A key file readable by group or others draws a warning on stderr on every use (POSIX only; on
  Windows a notice that this is not checked, section 10.6).
- `keygen ID` writes `~/.config/eyeo/keys/ID.key` (or `--dir DIR`). The complete file is written
  under a temporary name and then given its name in one step that cannot replace an existing
  file: it never overwrites (exit 5 if the name exists). Section 10 says which step on which
  platform.
- A NEW key requires an unlock string by default (`policy.reveal.require = "secret"`, section
  9.3), and `keygen` needs that string at that moment (section 9.5). Without it, and without one
  of the two explicit alternatives -- `--require ack`, or `--unprotected` for a key with no policy
  -- `keygen` fails (exit 2) and writes nothing. Why: the failure this is designed against is
  the protection being left out by accident, so leaving it out has to be something the caller
  typed. The library mirrors it: `eyeo.keygen(id)` means `require="secret"`; no policy is
  `require=None`.

Which key hides a new value (`set`, `hide`, `import`), first rule that applies:

1. `--key ID` (library: `key="ID"`).
2. If every readable eyeo value already in the store uses one single keyid: that keyid.
   If the store uses more than one: exit 2, "--key required".
3. A key whose id equals the store's name (file stem) if such a key file exists.
4. Otherwise exit 3 with a message that names `eyeo keygen`.

## 4. Stores

A store is a JSON file whose top level is an object or an array. (Other formats are a later
version; the value format above is already safe for them.)

Resolution of the STORE argument:

- Contains `/` (on Windows also `\` or `:`) -> that path, exactly.
- Bare name N -> for each directory in `$EYEO_PATH` (a list separated by `:`, on Windows by `;`)
  if set, otherwise only `~/.config/eyeo/`: `DIR/N`, then `DIR/N.json`. First existing file wins.
  The current directory is NOT searched: a file there is addressed as `./N.json`.
- A new store named by a bare name is created as `<first search dir>/N.json`, mode 0600.
- `eyeo link NAME FILE` makes `~/.config/eyeo/NAME.json` a symlink to FILE (absolute path), so a
  config file that lives with its application has a short name. Refuses to replace an existing
  entry (exit 5).

Writing:

- Every read-modify-write holds an exclusive lock on `.<file name>.lock` beside the REAL file:
  `flock` on POSIX, a byte-range lock on Windows (section 10). It waits until it has the lock.
- The real path is resolved first; a symlink is never replaced by a regular file.
- Write = temp file in the same directory, fsync, `os.replace`. An existing file keeps its mode,
  uid and gid. If ownership cannot be kept (not owner, not root), the write fails (exit 5) and
  the file is untouched. A new file is 0600. (Mode, uid and gid are POSIX; section 10 says what
  happens on Windows.)
- Existing key order is preserved. Output is `json.dumps(indent=2, ensure_ascii=False)` + `\n`.
- Readers take no lock.

## 5. Paths

`a.b[2].c`; `a."b.c"` for keys containing dots or brackets, with `\"` and `\\` inside the quotes
for a quote and a backslash; `""` is the empty key; `[0]` at the start for a top-level array;
negative indexes are allowed for reading only. The empty path means the whole document where a
path is optional. `set` creates missing intermediate objects; an array index equal to the
length appends.

## 6. CLI

    eyeo [--format json|text|yaml] <verb> ...

`--format` may also come from `$EYEO_FORMAT`. Default `json`. `yaml` needs PyYAML and fails
loudly (exit 2) without it. `text` is for people; its layout is not a contract.

Output contract:

- stdout carries the result only, as one JSON document followed by `\n` (in `json` format).
- Diagnostics and warnings go to stderr as plain lines prefixed `eyeo: `.
- `eyeo` with no arguments at all prints a short guide to the common cases on stderr (plain
  text, under 20 lines) and exits 2. `eyeo --help` is the full verb list (stdout, exit 0).
  `eyeo --version` prints `eyeo <version>` (stdout, exit 0).
- An error is one JSON object on stderr (in `json` format), nothing on stdout:
  `{"error": {"code": "<name>", "exit": <n>, "message": "<text>"}}`
- Exit codes: 0 ok | 1 internal (`internal`) | 2 usage (`usage`) | 3 not found (`not_found`;
  also a required unlock string that was not given) | 4 crypto / unreadable value (`crypto`;
  also a wrong unlock string) | 5 blocked (`blocked`: a write refused, or plaintext under a
  guarded key not acknowledged).
  `exec` returns the child's exit code when the child ran.

### Shape verbs (never load a key, can never print a value)

`eyeo ls` -- the stores that can be addressed by name:

    {"stores": [{"name": "house", "file": "/home/x/.config/eyeo/house.json"}, ...]}

`eyeo ls STORE [PATH] [--depth N]` -- entries below PATH, depth 1 by default, `--depth 0` = all:

    {"store": "house", "file": "...", "path": "ha",
     "entries": [
       {"path": "ha.username", "key": "username", "type": "string", "hidden": false},
       {"path": "ha.password", "key": "password", "type": "hidden", "hidden": true, "keyid": "house"},
       {"path": "ha.hosts",    "key": "hosts",    "type": "array",  "hidden": false, "count": 2}
     ]}

- `type`: `object|array|string|number|boolean|null|hidden`. The type of a hidden value's
  plaintext is not known without the key and is not shown.
- `count` for containers. `readable: false` is added to a hidden entry this copy cannot read
  (R2); `keyid` is present only if printable (R3).
- With depth > 1 the list is flat, parents before children, document order.
- Every `path` printed is valid input for the path syntax of section 5 (quoted and escaped where
  the key needs it). For an array element `key` is the integer index.
- PATH pointing at a scalar gives one entry for it.

`eyeo doctor STORE` -- the one shape verb that loads keys, to prove values decrypt. Prints
counts only:

    {"store": ..., "file": ..., "mode": "0600",
     "keys": [{"keyid": "house", "file": "...", "found": true, "mode": "0600"}],
     "hidden": {"total": 3, "verified": 3, "failed": 0, "unreadable": 0, "no_key": 0}, "plain_strings": 5}

`mode` is the file's permission bits as four octal digits; on Windows, which has none, it is
`null`, and the report there also carries `"permissions_checked": false`, right after `mode`: eyeo
did not check who can read the store or its key files (section 10.6). On POSIX the field is absent.

`no_key` counts values whose key file is missing or unusable (they are not in `failed`). Exit 3
if `no_key` > 0, otherwise exit 4 if `failed` or `unreadable` > 0 (report still printed on
stdout).

A key entry whose file was found and read also carries `"require"`: `null` (no policy), `"ack"`
or `"secret"`. An unusable key has `"usable": false` and `"problem"` (the error text; for a
`secret` key that is usually the unlock string not being given). `"check": false` marks a
`secret` key whose unlock string does not match the key file's check value; values that then
fail to decrypt count as `no_key`, not `failed` (section 9.3).

### Read verbs (masked unless told otherwise)

`eyeo show STORE [PATH] [--values masked|raw|reveal]`
`eyeo get STORE PATH [--values masked|raw|reveal]` -- same, path required.

Prints the subtree as data in the output format. `masked` (default): every hidden value is the
string `eyeo:hidden`, no key is loaded. `raw`: exactly as stored. `reveal`: decrypted in place.
Plain data is never altered (except removing the escape in `masked` and `reveal`).

`eyeo reveal STORE PATH [--out FILE]` -- THE plaintext verb.

- Result is a string: printed raw followed by `\n` when the format is `json` or `text` and
  `--format` was not given explicitly; so `$(eyeo reveal house ha.password)` works. With an
  explicit `--format json` it is JSON-encoded.
- Any other result (number, container, ...): a JSON document; hidden values inside a container
  are all decrypted.
- A plain value at PATH is returned as it is (no key needed).
- `--out FILE` writes there instead (0600 from creation, atomic), prints nothing.

### Write verbs

Each prints a receipt on success, e.g.
`{"ok": true, "action": "set", "store": "house", "file": "...", "path": "ha.password", "hidden": true, "keyid": "house"}`.
A receipt never contains a value.

`eyeo set STORE PATH [VALUE | -] [--env VAR] [--json] [--plain] [--key ID] [--force]`

- Value from the argument, from stdin (`-`; ONE trailing line ending, `\n` or `\r\n`, is
  dropped), or from `--env VAR`. Exactly one source.
- Default: the value is a string. `--json`: the input is parsed as JSON and keeps its type.
- Hidden by default. `--plain` stores it readable (strings get the escape when needed; a JSON
  container given with `--json --plain` is stored as plain data).
- Refuses to replace a hidden value, or a container holding one, without `--force` (exit 5).

`eyeo del STORE PATH [--force]` -- same guard. A present `null` is deletable; absent is exit 3.

`eyeo hide STORE [PATH] [--node] [--key ID]`

- PATH is a plain scalar (any type): hide it.
- PATH is a container (or omitted = whole document): hide every plain STRING leaf below it;
  numbers, booleans and nulls are left alone. Already hidden values are skipped (unreadable ones
  included). Escaped strings are hidden as their literal.
- `--node`: hide the container at PATH as ONE value. Refused if it contains a hidden value
  (exit 5).
- Receipt carries `"hidden_count": N`. PATH already hidden: exit 5.

`eyeo import STORE PATH (--stdin | --env PREFIX) [--plain] [--key ID] [--force]`

- `--stdin`: a JSON document. `--env PREFIX`: an object of every environment variable whose name
  starts with PREFIX, prefix removed.
- Not `--plain`: string leaves are hidden; strings that start with `eyeo:` are carried over
  untouched -- hidden values, unreadable ones and escaped (`eyeo::`) ones alike, so the output of
  `show --values raw` imports back unchanged. `--plain`: stored as given (escape applied where needed).

`eyeo keygen ID [--dir DIR] [--require secret|ack | --unprotected] [--unlock-file ID=FILE]` -- see
sections 3 and 9. The receipt carries `"require"`: `"secret"`, `"ack"` or `null`.

`eyeo link NAME FILE` -- see section 4.

`eyeo policy ID [--dir DIR] [--require ack | --unprotected] [--ack ID]` and
`eyeo rekey STORE --from OLD --to NEW [--ack ID] [--unlock-file ID=FILE ...]` -- see section 9.4.

Every verb that encrypts or decrypts takes `--unlock-file KEYID=FILE` (repeatable); every verb
that hands plaintext to the caller or to a child takes `--ack KEYID` (repeatable). Section 9.5.

### Use verbs (decrypt, but the value does not go to the caller's stdout)

`eyeo exec STORE --env VAR=PATH [--env VAR=PATH ...] [--no-mask] -- COMMAND [ARGS...]`

- Runs COMMAND with each VAR set to the revealed value at PATH (strings as they are, anything
  else as compact JSON). The rest of the environment is inherited. No shell is involved.
- The child's stdout and stderr are passed through line by line with every occurrence of an
  injected value (hidden or plain, length >= 3) replaced by `[hidden:PATH]`. `--no-mask` connects the child's
  stdout/stderr directly.
- stdin is inherited. Exit code is the child's (on POSIX 128+N if it was killed by signal N;
  Windows has no signals, the child's exit code is passed on as it is). If the command cannot be
  started: exit 3.
- `EYEO_ACK`, `EYEO_UNLOCK` and `EYEO_UNLOCK_FILE` are removed from the child's environment; the
  rest is inherited (section 9.2).
- Injected values are matched as substrings (the caller's own secrets: a miss is the failure).
- Masking is line-based: a value that contains a newline, or that the child prints in another
  encoding (base64, URL-encoded), is not caught. Say so in `--help`.

`eyeo mask STORE [PATH] [--match exact|substr] [--token TEXT] [--min-len N] [-i]`

- Filter: stdin to stdout. Every occurrence of every hidden STRING value below PATH (decrypted
  in memory) is replaced by `[hidden:<path of the value>]`, or by TEXT if `--token` is given.
- `--match exact` (the default): a value is replaced only where no word character (Unicode
  letter, digit, underscore) touches it on either side, so `Ann` is not replaced inside `Annual`.
  The price: a value glued to other letters or digits (`xAnn`, `Ann2`) is NOT caught.
  `--match substr`: replaced anywhere it occurs. Any other mode is exit 2. More modes (regex,
  plugins) are a later version.
- Longest values first. Values shorter than `--min-len` (default 3) are not used; their count is
  reported on stderr. `-i` ignores case.
- Hidden non-string values and hidden containers: their string leaves are used, path of the
  hidden value is the label.
- Works on text decoded as UTF-8 with `surrogateescape`, so arbitrary bytes pass through.
- Matching beyond these two literal modes (patterns, name variants) belongs to the caller: see Scope in section 1.

`eyeo hint` prints the short rules for agents (text, always).

## 7. Library (Python)

One importable file, `eyeo.py`, which is also the CLI (`python3 eyeo.py ...`, or the `eyeo`
command of an installed package). No output on import, no global state. Python 3.10+, depends
on `cryptography`. `eyeo.__version__` is the version string.

    import eyeo

    store = eyeo.open("house")              # same resolution as the CLI; eyeo.open(path) too
    store = eyeo.open("ids", unlock={"ids": text})   # unlock strings for 'secret' keys (section 9.5)
    eyeo.stores()                           # [{"name":..., "file":...}]
    store.ls(path="", depth=1)              # list of entry dicts as in section 6
    store.show(path="", values="masked", ack=None)   # plain Python data; "masked" | "raw" | "reveal"
    store.get(path)                         # data in which every hidden value is an eyeo.Secret
    store.reveal(path, ack=None)            # plaintext value(s); ack = key id(s), section 9.2
    store.rekey(old, new, ack=None)         # returns the number of values moved (section 9.4)
    store.set(path, value, hidden=True, key=None, force=False)
    store.delete(path, force=False)
    store.hide(path="", node=False, key=None)      # returns the number of values hidden
    store.mask(text, path="", token=None, min_len=3, ignore_case=False, match="exact")   # returns str
    store.doctor()                          # the report dict

    secret = store.get("ha.password")       # eyeo.Secret
    secret.reveal(ack=None)                 # the plaintext
    str(secret), repr(secret), f"{secret}"  # all "<eyeo hidden>"
    secret.keyid

    eyeo.keygen(keyid, dir=None, require="secret", unlock=None, kdf=None)   # require: "secret" | "ack" | None
    eyeo.key_policy(keyid, dir=None)        # {"keyid", "file", "require", and for secret: "kdf", "n", "r", "p"}
    eyeo.set_policy(keyid, require, dir=None, ack=None)   # "ack" or None only; True if the file changed
    eyeo.read_unlock_file(path)             # the file rule of section 9.5, for callers that pass unlock=
    eyeo.AccessNotCheckedWarning            # the warning category of the Windows notice (section 10.6)

- `Secret` holds the stored string and decrypts on `reveal()`. It defines `__str__`, `__repr__`
  and `__format__` to return `<eyeo hidden>`; it is not JSON-serialisable, not picklable
  (`__reduce__` raises `TypeError`), and compares by identity. Nothing in it prints or logs
  plaintext.
- Every operation reads the file fresh; write methods take the lock. A `Store` object keeps no
  cached document and no derived key. The `Secret`s returned by ONE `get()` call share one key
  cache, so a two-part key is derived once for all of them; the acknowledgement is still asked
  on every `reveal()`.
- Values given to `set` / `import_value` must be plain JSON data: object keys are strings, numbers
  are finite, no other types (bytes, tuples, objects). Anything else is `EyeoError(usage)` and the
  file is untouched; nothing is coerced. A container that contains itself, or data nested deeper
  than 100 levels (`eyeo.MAX_DEPTH`), is refused the same way; a write that would make the whole
  document deeper than that is refused; a store file nested deeper is refused on read. A store file containing `NaN`/`Infinity` literals is not
  valid JSON and is refused on read.
- Errors: `eyeo.EyeoError` with `.code` (the name), `.exit` (the number), `.message`. No
  `assert` in the module. No silent fallback anywhere: what is not listed in this file as a
  resolution order is an error.
- Low level, for ports and tests: `eyeo.seal(key_bytes, keyid, value, nonce=None) -> str`,
  `eyeo.unseal(key_bytes, stored) -> value`, `eyeo.parse(stored) -> (version, keyid, nonce, ciphertext_and_tag)`,
  `eyeo.derive(key_bytes, keyid, unlock, salt, n, r, p) -> (cipher_key, check)` (section 9.3).

## 8. Test vectors

`vectors.json` holds cases a port must reproduce: for each, `key` (base64), `keyid`, `nonce`
(base64), `value` (JSON), `stored` (the full string). Plus `invalid`: strings every
implementation must reject, each with the reason. The Python tests check the vectors with a
decryption written directly against the cipher primitive, not through `eyeo.unseal`.

`derived` holds two-part keys (section 9.3): `key` (the key-file key), `keyid`, `unlock`, `kdf`,
`n`, `r`, `p`, `salt`, and what they must give: `cipher_key`, `check`, and a `stored` value sealed
under `cipher_key` with `nonce`. The Python tests recompute them with `hashlib.scrypt`, a
different scrypt implementation from the one `eyeo.py` uses.

## 9. Key policy

Some stores must not be opened in passing -- say, a list of real names that only one scrubbing
process should ever read. A key file can therefore say what it takes to turn its
values back into plaintext. It is one optional object in the key file:

    "policy": {"reveal": {"require": "ack"}}

    "policy": {"reveal": {"require": "secret", "kdf": "scrypt", "n": 32768, "r": 8, "p": 1,
                          "salt": "<base64 of 16 bytes>", "check": "<base64 of 32 bytes>"}}

This stays hygiene (section 1): bumpers on the kitchen edges, not a vault.

### 9.1 Reading a policy

- No `policy` field, or `"policy": {}`: no policy. Exactly the behaviour of sections 1 to 8.
- `policy` is an object of rules. The only rule today is `reveal`. A rule is an object;
  `reveal.require` is `"ack"` or `"secret"`. `ack` has no other field. `secret` has exactly the
  fields shown above, all required: `kdf` is `"scrypt"`; `n` is a power of two from 16384 to
  1048576; `r` is 8; `p` is 1 to 16; `salt` and `check` are standard base64 of 16 and 32 bytes.
- Anything else is an ERROR (exit 4) wherever the key is loaded: an unknown rule, an unknown
  field in a rule, an unknown `require`, an unknown `kdf`, a parameter out of range, a wrong
  type. Nothing is ignored and nothing has a default: a policy written by a newer eyeo must not
  be quietly weakened by an older copy that does not understand it.
- Shape verbs (`ls`, masked or raw `show` / `get`) never load a key and so never look at it.
- New rules, new `require` values and new KDFs are how this grows. There are no per-key
  fields outside `policy`.

### 9.2 `ack`: a guard

"Guarded" below means a key whose policy says `ack`. The key file alone still decrypts. But
plaintext under the key is handed to the CALLER only
when the caller names the key in an acknowledgement. Otherwise: exit 5 (`blocked`), nothing on
stdout, and a message that names the key id and the three ways to acknowledge (9.5).

| operation | under a guarded key |
|-----------|---------------------|
| `reveal`; `show` / `get --values reveal`; library `store.reveal()`, `store.show(values="reveal")`, `Secret.reveal()` | needs the acknowledgement |
| `exec` | needs the acknowledgement. The child gets the plaintext and the caller chose the child: `exec ... --no-mask -- printenv` is a reveal with one more word, and output masking is best effort (section 6). |
| `rekey` away from the key (it is `--from`) | needs it: moving the values under an unguarded key takes the guard off. |
| `policy` removing the guard from the key file | needs it, for the same reason. |
| `mask`, library `store.mask()` | not needed: the output has the values taken OUT. This is how a scrubber uses a guarded list. |
| `doctor` | not needed: counts only. |
| `ls`, masked and raw `show` / `get`, `store.get()` (returns `Secret`s, decrypts nothing) | not needed: no key is loaded. |
| `set`, `hide`, `import`, `del`, `rekey` INTO the key | not needed: they only encrypt or delete. |

- A plain (not hidden) value in a store has no key and is never guarded.
- A subtree with values under several guarded keys needs each of them named. The first one
  missing fails the whole operation; there is no partial output.
- An acknowledgement belongs to one call. It is not remembered.
- `exec` does not pass `EYEO_ACK`, `EYEO_UNLOCK` or `EYEO_UNLOCK_FILE` on to the child: they open
  more than the values the caller asked to inject.

### 9.3 `secret`: a two-part key

The key that encrypts and decrypts is not in the key file. It is made, at use time, from the
key file's `key` AND an unlock string that eyeo stores nowhere. The key file alone decrypts
nothing; so does the string alone. `secret` does not also ask for an acknowledgement: giving
the unlock string for key K is already an explicit act that names K (9.5), and `exec` -- the
recommended way to use a value -- has to stay one step for whoever was given the string.

    out        = scrypt(password = key || UTF-8(unlock),
                        salt     = "eyeo:secret:" || keyid || ":" || salt,
                        N = n, r = r, p = p, length = 64)
    cipher key = out[0:32]        the AES-256-GCM key for every value that names this keyid
    check      = out[32:64]       stored in the key file as policy.reveal.check

- `key` is the 32 bytes of the key file's `key` field; `keyid`, the literal text and the `:` are
  ASCII; `salt` is 16 random bytes made by `keygen`, one per key. The unlock string is used
  byte for byte as UTF-8: no trimming, no case folding, no Unicode normalisation. It must not
  be empty.
- Why scrypt and not HKDF: the unlock string may be chosen by a person. HKDF is right for
  input that is already a strong key; for a guessable one it lets an attacker test guesses at
  the speed of a hash. scrypt makes each guess cost time and memory. It needs no new
  dependency (`cryptography` has it; `hashlib` too, which is what the tests check against).
- Parameters are written into each key file so a port reproduces them and so they can be raised
  later without a format change. New keys get n = 32768, r = 8, p = 1: about 32 MiB and a few
  hundredths of a second per derivation on an ordinary machine. Modest on purpose. A caller of
  the library may choose others at `keygen` (`kdf={"n": ...}`) inside the range of 9.1.
- At most one derivation per key per operation (one CLI run, one library call; the `Secret`s
  of one `get()` share it, section 7).
- The value format does not change: version byte `0x01`, same header, same AAD. A value names
  its key id, and the key file says how the cipher key for that id is obtained -- the same
  place that already names the cipher (`algo`). R1 to R3 hold unchanged. A value therefore
  cannot say by itself "I need an unlock string"; the key file says it, and an operation asks
  the key file before it touches a value.
- The check value is for verification only; decryption is not gated on it:
  - Encrypting (`set`, `hide`, `import`, `rekey` into the key) with a string whose check value
    does not match is refused (exit 4, "wrong unlock string for key X") before the store is
    touched. So a typing mistake cannot hide a value under a string nobody knows.
  - Decrypting is attempted with the derived key whatever the check says. If it fails and the
    check did not match, the error is "wrong unlock string for key X" (exit 4); if it fails
    and the check matched, it is the ordinary "decryption failed (wrong key or corrupt
    value)". Either way: no plaintext, no partial output.
  - `doctor` reports `"check": false` and counts values that then fail as `no_key`.
  - Cost of having it: someone who already holds the key file can test guesses of the unlock
    string against `check` without having a store. Each guess costs one scrypt run; that, and
    the fact that the key file must be had first, is the mitigation. It adds nothing for
    someone who holds a store as well: the GCM tag of any value is the same test.
- Errors: unlock string not given for a key that needs one: exit 3 (`not_found`), the message
  names the key and the ways to give it (9.5). Wrong: exit 4 as above. No error, receipt,
  warning or report ever contains an unlock string, a part of one, or the content of
  `EYEO_UNLOCK`.
- What needs the string: everything that encrypts or decrypts under the key -- `set`, `hide`,
  `import`, `reveal`, `show` / `get --values reveal`, `exec`, `mask`, `doctor`'s verification,
  `rekey` (from it or into it), and `keygen` when it creates the key. What does not: `ls`,
  masked and raw `show` / `get`, `del`, `link`, `policy` (read), plain values.
- Lose the unlock string and every value under the key is lost. There is no recovery.

### 9.4 Changing a policy, changing the string: `policy` and `rekey`

A key file's cipher key never changes after `keygen`. That is the invariant that keeps every
store readable at every moment.

`eyeo policy ID [--dir DIR]` prints what the key file demands: `{"keyid", "file", "require"}`
plus `kdf`, `n`, `r`, `p` for `secret`. No key material, salt or check value. The key file is
looked for in DIR, else `$EYEO_KEY_PATH`, else `~/.config/eyeo/keys` (there is no store whose
directory could be searched).

`eyeo policy ID --require ack` and `eyeo policy ID --unprotected` edit the key file (locked,
atomic, mode and owner kept, other fields untouched): no policy <-> `ack` leaves the cipher key
alone, so nothing else has to change. Removing `ack` needs `--ack ID`. Receipt:
`{"ok": true, "action": "policy", "keyid", "file", "require", "changed"}`.

Anything to or from `secret` -- adding it to an existing key, removing it, another unlock
string -- changes the cipher key, so `policy` refuses it (exit 5), changes nothing, and says
what to do instead:

1. `eyeo keygen NEWID` with the policy (and unlock string) wanted. Its check value is written
   here, before any store is converted.
2. `eyeo rekey STORE --from ID --to NEWID` for EVERY store that uses ID.
3. `eyeo doctor STORE` for each.
4. Only then delete the old key file.

At every point in between, each store is entirely under the old key or entirely under the new
one (for the values that named ID), and both key files exist. An interruption loses nothing;
run the remaining `rekey`s.

`eyeo rekey STORE --from OLD --to NEW` (library `store.rekey(old, new, ack=None)`):

- Under the store lock: every hidden value that names OLD is decrypted, then sealed under NEW
  with a fresh nonce, then the file is written once (section 4). Receipt:
  `{"ok": true, "action": "rekey", "store", "file", "from", "to", "rekeyed": N}`.
- If ANY value under OLD cannot be decrypted, or NEW cannot be used (missing key file, missing
  or wrong unlock string), it fails and the file is untouched.
- Values under other key ids are not touched, byte for byte. An unreadable value (R2) whose
  header names another valid key id is left alone; one whose header names OLD, or no valid
  key id, makes `rekey` refuse (exit 4): it might be one of OLD's.
- OLD and NEW must differ (exit 2). Each `secret` key among them needs its own unlock string;
  since sources name the key id (9.5), old and new strings are given the same way, side by side.
- An OLD guarded by `ack` needs `--ack OLD`. (A `secret` OLD needs its unlock string, which is
  the stronger demand.)
- No value under OLD: receipt with `"rekeyed": 0`, file untouched.

### 9.5 Where the acknowledgement and the unlock string come from

All of it, in one place. Key ids may contain `.`, `_` and `-`, so they are never part of a
variable NAME; they are named in the VALUE. One export therefore cannot open every key.

| what | CLI | library | environment |
|------|-----|---------|-------------|
| acknowledge key K | `--ack K` (repeatable) | `ack="K"` or `ack=["K", ...]` | `EYEO_ACK=K[,K2...]` |
| unlock string of key K | `--unlock-file K=FILE` (repeatable) | `eyeo.open(store, unlock={"K": string})`; `eyeo.keygen(..., unlock={"K": string})` | `EYEO_UNLOCK_FILE=K=FILE[:K2=FILE2...]` (on Windows `;` in place of `:`), or `EYEO_UNLOCK=K=STRING` |

- The library reads these three variables exactly as the CLI does, like `EYEO_PATH`. Nothing
  else in the environment is looked at, and none of them changes anything for a key without a
  policy.
- `EYEO_ACK`: key ids separated by commas, nothing else (no spaces, no wildcard, not empty):
  otherwise exit 2 when a guarded key is met. It is read at each reveal.
- An unlock string is NEVER a command-line argument (arguments show in the process list).
  There is no option that takes one.
- `EYEO_UNLOCK` holds one `KEYID=STRING`; everything after the first `=` is the string. For more
  than one key use files. `EYEO_UNLOCK_FILE` is a list of `KEYID=FILE` separated by `:` -- on
  Windows by `;`, so that `K=C:\Users\me\k.txt` is one entry. A malformed variable is exit 2
  when a `secret` key is used; its content is never echoed.
- A file: UTF-8; ONE trailing line ending (`\n` or `\r\n`) is dropped; must then be non-empty.
  Read only when its key is used. Readable by group or others: a warning on stderr, as for a key
  file (POSIX only; on Windows a notice that this is not checked, section 10.6).
- Exactly one source may name a given key. Two (say `EYEO_UNLOCK` and `--unlock-file`) is exit
  2; there is no precedence to remember. None is exit 3.
- No prompt, ever: agents have no terminal. Refusal with a message instead.

## 10. Platforms

The commands, the files and the value format are the same on Linux, macOS and Windows: a store or
a key file written on one opens on the others. This section is the complete list of what differs.
Where it says nothing, the behaviour is the same everywhere.

### 10.1 Where files are, and how lists are written

- `~/.config/eyeo` on every platform, Windows included, so that the layout is the same on every
  machine. `~` is Python's `Path.home()`: `$HOME` on POSIX, `%USERPROFILE%` on Windows (where
  `HOME` is not looked at).
- `EYEO_PATH`, `EYEO_KEY_PATH` and `EYEO_UNLOCK_FILE` are lists. The separator is the platform's
  own, the one `PATH` uses (`os.pathsep`): `:` on POSIX, `;` on Windows, where every absolute path
  has a colon in it. On Windows: `EYEO_UNLOCK_FILE=ids=C:\Users\me\ids.txt;two=D:\two.txt`.
  A directory or file whose name contains the separator cannot be named in these variables; use
  `--unlock-file`, `--dir` or a path argument. `EYEO_ACK` is separated by commas everywhere.
- A STORE argument is a path if it contains `/`; on Windows also if it contains `\` or `:` (a
  drive letter; a bare name with a colon in it would leave the search directory). Otherwise it
  is a bare name (section 4).
- Windows reserves some names for devices (`con`, `nul`, `aux`, `prn`, `com1` ...). eyeo does
  not check for them; do not use them as key ids or store names.

### 10.2 Text

- Input: ONE trailing line ending, `\n` or `\r\n`, is dropped from a value read from stdin
  (`set ... -`) and from an unlock file -- the same rule on every platform, so that the same file
  gives the same string wherever it is read. Nothing else is trimmed.
- Output: eyeo writes `\n`, never `\r\n`, on every platform: store files, key files, stdout.
  (`--help` and warnings go through Python's text layer and end their lines the platform's way.)
- Everything is UTF-8, in and out, whatever the console code page. A shell that pipes text in
  another encoding has changed a non-ASCII value before eyeo sees it (Windows PowerShell 5 does
  that unless told otherwise): give such a value with `--env` or from a file.

### 10.3 The lock

What is guaranteed is the same everywhere: at most one read-modify-write per store file (and per
key file, for `policy`) at a time, among all eyeo processes and threads on the machine; the
second one waits, without a time limit, and then works on what the first one wrote. The lock is
gone when its holder ends, however it ends. Readers take no lock on any platform.

| platform | how | notes |
|----------|-----|-------|
| Linux, macOS, other POSIX | `flock(LOCK_EX)` on the lock file | Advisory: it binds eyeo, not a program that writes the store without asking. On a network filesystem it is as good as that filesystem's `flock`. |
| Windows | an exclusive lock on the first byte of the lock file (`msvcrt.locking`), asked for every 50 ms until it is granted | Released explicitly after the write; the system releases it if the process dies. |
| neither `fcntl` nor `msvcrt` | none | Every write fails (exit 5). There is no unlocked write. |

### 10.4 Replacing a file

A write is a temporary file beside the target, flushed to disk, then `os.replace` (section 4): a
reader gets the old complete file or the new complete file, on every platform.

On Windows a file cannot be replaced while another program holds it open (a reader caught in the
middle of its read, a virus scanner, an indexer). eyeo tries again for about two seconds (40 tries,
50 ms apart) and then fails with exit 5, the file untouched. The other way round, a read that
collides with a write may fail there (exit 3): run it again. Neither happens on POSIX.

### 10.5 Creating a key file without ever replacing one

The complete key file is written under a temporary name in the key directory, then:

| platform | the step that gives it its name | if the name is taken |
|----------|----------------------------------|----------------------|
| POSIX | `link()` (a rename would replace) | `link()` refuses: exit 5, existing file untouched |
| Windows | `rename()`, which on Windows refuses an existing name; tried again for about two seconds if another program has the new file open | `rename()` refuses: exit 5, existing file untouched |

A POSIX filesystem without hard links (FAT, some network and FUSE mounts) cannot do the first:
`keygen` fails there (exit 5). No weaker method is used instead; make the key in another
directory (`--dir`) and move it.

### 10.6 Who can read the files

On POSIX this is the file mode: a new store, key file or `reveal --out` file is 0600, the
directory eyeo creates for a new key or a new bare-name store is 0700 (missing parents of it get
the system's default), an existing file keeps its mode and owner when it is rewritten, and a key
or unlock file that group or others can read draws a warning (sections 3, 4 and 9.5).

Windows has no modes, and eyeo does not pretend otherwise. There it sets no permissions, checks
none and keeps none -- and says so (below):

- Who can read a store or a key file is decided by the access control list (ACL) the file inherits
  from its directory. The default place, `%USERPROFILE%\.config\eyeo`, is inside the user's
  profile, which Windows normally keeps to that user, administrators and the system. eyeo does not
  verify this. `icacls` shows it.
- A rewritten file is a new file: it inherits from the directory again. Permissions that were set
  by hand on the old file itself are not carried over; set them on the directory.
- `doctor` reports `"mode": null` and `"permissions_checked": false` (section 6). There is no
  warning about a particular key file or unlock file that others can read, because eyeo cannot
  tell.
- The notice. Where eyeo on POSIX makes a key file or a `reveal --out` file 0600, or checks the
  mode of a key file or an unlock file -- when `keygen` has created a key file, each time a key
  file is loaded, each time an unlock file is read, when `reveal --out` has written its file --
  on Windows it issues this notice instead:

      on Windows eyeo does not set or check who can read key files, unlock files and files
      written by reveal --out, so other accounts may be able to read them: check the access
      control list (ACL) of these files and of the folders they are in

  (one line). The library issues it with `warnings.warn`, category `eyeo.AccessNotCheckedWarning`
  (a subclass of `UserWarning`), from one place in `eyeo.py` with one fixed text, so Python's
  default warning filter shows it once per process; the caller's warning filters apply to it as
  to any warning. The CLI prints it on stderr as `eyeo: warning: <text>`, at most once per run,
  whatever warning filters the Python running it has. It never goes to stdout, into a report,
  receipt or other output data, or into the file `reveal --out` writes, and it changes no exit
  code. `exec` prints it, when it does, before the child starts; the child's stdout, stderr and
  exit code are untouched. Commands that load no key file, read no unlock file and write no
  `reveal --out` file (for example `ls`, masked or raw `show` / `get`, `del`, `link`) do not
  print it. Writing a store file draws no notice: its hidden values are encrypted, and who can
  read it is decided as described above. Nothing of this happens on POSIX.
- (eyeo asks for 0700 when it creates a directory, as on POSIX. Recent Python versions on Windows
  turn exactly that request into an ACL for the current user only; older ones ignore it. Do not
  rely on it.)

### 10.7 `link`

`eyeo link` makes a symbolic link. On Windows that needs the right to create one (Developer Mode,
or an elevated prompt); without it `link` fails with exit 5. A path argument does the same job
without a link.

### 10.8 `exec`

- COMMAND is started directly, without a shell, on every platform. On Windows that means an
  executable is looked for (`tool` finds `tool.exe`); for a batch file give its full name
  (`tool.cmd`) or go through `cmd /c`.
- Exit code: section 6. There is no 128+N on Windows.
- Environment variable names ignore case on Windows. So `--env pw=A --env PW=B` names one
  variable twice (exit 2); an injected variable replaces an inherited one whatever its case; and
  `import --env PREFIX` sees the names as Python presents them there, in upper case.
- Masking compares UTF-8 text. A child that writes a non-ASCII value in a console code page has
  printed it "in another encoding" (section 6): it is not caught.

## 11. Not in v1

YAML / TOML / .env stores; public-key mode (write without being able to read); a shared team
store directory; ports (npm, Rust); a packaged rule set for AI agents; padding to hide value
length (the ciphertext length shows the plaintext length); a wrapped data key (so that the
unlock string could change without `rekey`); `rekey` across many stores in one command;
setting or checking ACLs on Windows.
