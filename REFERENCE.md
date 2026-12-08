# eyeo reference

The working reference: commands, keys, the library, platforms, tests. [README.md](README.md) is the
introduction; [SPEC.md](SPEC.md) is the contract, and where this file and SPEC.md disagree, SPEC.md
is right.

eyeo is one Python file, `eyeo.py`: the command-line tool and the importable library. It depends on
`cryptography`; `pip install "eyeo[yaml]"` adds PyYAML for `--format yaml`.

## Stores, paths, values

- A STORE is a JSON file. Name it by a bare name (`house` is `~/.config/eyeo/house.json`; `$EYEO_PATH`
  lists other directories to search) or by a path (`./config.json`; anything with a `/` in it).
- A PATH points into the document: `a.b[2].c`; `a."b.c"` for a key with a dot in it.
- A hidden value is one string, `eyeo:<payload>`. The payload is base64url, no padding, of
  `version(1) || keyid_length(1) || keyid || nonce(12) || ciphertext || tag(16)`, AES-256-GCM, with
  the version and key id authenticated. It uses only `A-Za-z0-9:_-`, so it needs no quoting in JSON,
  YAML, .env, INI, shell words or URLs. For example:

      "password": "eyeo:AQVob3VzZQe0yDz26mUDtQyPY-5EYGqVNFRuzAG9oYx8e7t5A74XRV7dKetPs9F2YIsj"

- Any string that starts with `eyeo:` is an eyeo value; one this copy cannot read is an error
  (exit 4), never plain text. A plain string that itself starts with `eyeo:` is stored as `eyeo::...`.
- `eyeo:hidden` is what a read shows in place of a hidden value. Feeding it back into `set` or
  `import` is refused.

## Verbs

`eyeo [--format json|text|yaml] VERB ...` (the option may also follow the verb; `$EYEO_FORMAT` sets a
default). stdout carries the result as one JSON document; an error is one JSON object on stderr.
Verbs that hide or read values also take `--unlock-file ID=FILE`; verbs that hand out plaintext take
`--ack ID`.

| verb | does | shows values? |
|------|------|---------------|
| `ls [STORE [PATH]] [--depth N]` | stores, or the entries below PATH | never (no key loaded) |
| `doctor STORE` | decrypts everything to prove it works; counts only | never |
| `show STORE [PATH] [--values masked\|raw\|reveal]` | a subtree as data | only with `--values reveal` |
| `get STORE PATH [--values ...]` | same, PATH required | only with `--values reveal` |
| `reveal STORE PATH [--out FILE]` | the plaintext, raw on stdout | yes -- the one verb for it |
| `set STORE PATH [VALUE \| -] [--env VAR] [--json] [--plain] [--key ID] [--force]` | store a value, hidden by default | no |
| `del STORE PATH [--force]` | delete | no |
| `hide STORE [PATH] [--node] [--key ID]` | hide plain values already in a store | no |
| `import STORE PATH (--stdin \| --env PREFIX) [--plain] [--key ID] [--force]` | store a JSON document or environment variables | no |
| `exec STORE --env VAR=PATH ... [--no-mask] -- COMMAND ...` | run a command with revealed values in its environment, output masked | to the child only |
| `mask STORE [PATH] [--match exact\|substr] [--token TEXT] [--min-len N] [-i]` | stdin -> stdout with hidden values replaced. Default `exact`: only where the value stands alone (`Ann` is not replaced inside `Annual`, and is not caught when glued to other letters or digits); `substr`: anywhere | no |
| `keygen ID [--dir DIR] [--require ack \| --unprotected]` | new key file, never overwrites; needs the unlock string unless one of the two options is given | no |
| `policy ID [--dir DIR] [--require ack \| --unprotected] [--ack ID]` | show what a key demands, or turn the guard on / off | no |
| `rekey STORE --from OLD --to NEW [--ack OLD]` | hide every value of key OLD again under key NEW, all or nothing | no |
| `link NAME FILE` | `NAME` becomes a short name for a config file that lives elsewhere | no |
| `hint` | a short rule sheet to give to an AI assistant that will use eyeo | no |

A value that starts with `-` needs `--` before it (`eyeo set house k --plain -- -x`) or `-` / `--env`.
Bare `eyeo` prints a short guide to the common cases; `eyeo --help` lists every verb;
`eyeo VERB --help` explains one; `eyeo --version` prints the version.

Exit codes:

| code | name | meaning |
|------|------|---------|
| 0 | | ok |
| 1 | `internal` | an internal error (for example, the `cryptography` package is missing) |
| 2 | `usage` | bad arguments or input |
| 3 | `not_found` | store, path or key not found; also: an unlock string was needed and not given |
| 4 | `crypto` | a value that cannot be read or decrypted; also: a wrong unlock string |
| 5 | `blocked` | a write refused, or a guarded key not acknowledged |

`exec` returns the child's exit code when the child ran.

## Keys and their policies

A key is a small JSON file, `~/.config/eyeo/keys/ID.key` (or in a directory listed in `$EYEO_KEY_PATH`,
or beside the store). It can carry one of two policies, or none.

- **Unlock string** (`secret`; what `eyeo keygen ID` makes). The real key is made from the key file AND
  a string you choose, each time it is used; the key file alone opens nothing. Everything that hides or
  reads a value needs the string; `eyeo ls` and the default `eyeo show` do not. Give it as
  `EYEO_UNLOCK='ID=the string'`, or keep it in a file and say `EYEO_UNLOCK_FILE=ID=/path/to/file` (or
  `--unlock-file ID=FILE`). It is never a command-line argument, and it should not live next to the key
  file. Lose the string and the data is gone.
- **Guard** (`ack`; `eyeo keygen ID --require ack`). The key file opens the values, but `reveal`,
  `show --values reveal` and `exec` refuse until you name the key: `--ack ID`, or `EYEO_ACK=ID`. It
  stops the accidental reveal, nothing more. `eyeo mask` and `eyeo doctor` work without it.
- **None** (`eyeo keygen ID --unprotected`). The key file alone decrypts; nobody is asked.

Which key hides a new value: `--key ID`; else the one key the store already uses; else a key named
like the store.

`eyeo policy ID` shows what a key demands. `eyeo policy ID --require ack` and
`eyeo policy ID --unprotected --ack ID` turn the guard on and off. Changing the unlock string, or
adding or removing one, means a new key and `eyeo rekey`:

    export EYEO_UNLOCK_FILE=house=/path/to/old.txt:house2=/path/to/new.txt    # each key names its own file
    eyeo keygen house2
    eyeo rekey house --from house --to house2                  # once for every store that uses the key
    eyeo doctor house                                          # then, and only then, delete house.key

`rekey` rewrites the store in one step or not at all, and leaves values under other keys alone.
Section 9 of SPEC.md has the details.

## Library

    import eyeo

    store = eyeo.open("house")                  # a name or a path; reads EYEO_UNLOCK like the CLI,
                                                # or: eyeo.open("house", unlock={"house": text})
    store.show()                                # {"ha": {"password": "eyeo:hidden", "username": "bob"}}
    store.ls("ha")                              # names and types, never values
    secret = store.get("ha.password")           # an eyeo.Secret: str(), repr() and f"{...}" give "<eyeo hidden>"
    secret.reveal()                             # the plaintext
    store.reveal("ha.password")                 # the same in one call
    store.set("ha.token", "new value")          # hidden by default; hidden=False for a plain value
    store.hide("ha")                            # hide the plain strings below a path
    store.delete("ha.token", force=True)
    store.mask("some text")                     # hidden values replaced by [hidden:PATH]
    store.doctor()                              # the report dict
    eyeo.keygen("house2", unlock={"house2": text})

Every call reads the file fresh; writes are locked and atomic. Failures are `eyeo.EyeoError` with
`.code`, `.exit` and `.message`. Section 7 of SPEC.md lists everything.

## Platforms

Linux, macOS and Windows, Python 3.10+; the test suite runs on all three
(`.github/workflows/test.yml`). The commands, the files and the value format are the same everywhere,
and a store or key file written on one system opens on the others. What differs on Windows:

- Files live in the same place, `%USERPROFILE%\.config\eyeo`.
- **eyeo does not set or check file permissions on Windows.** On Linux and macOS its files are created
  with mode 0600 and a key file that others can read draws a warning. Windows has no such modes: who
  can read a store or a key file is decided by the permissions of the directory it is in.
- **It says so where it matters most.** On Windows, `eyeo keygen` and `eyeo reveal --out`, which write a
  key or a plaintext value to a new file, print a notice on stderr, once per run: eyeo cannot restrict
  who may read the file it has just written; check its access control list (ACL) and that of its
  folder. Loading a key file or reading an unlock file prints nothing; `eyeo doctor` reports
  `"permissions_checked": false`. The library's `eyeo.keygen` issues the same notice as a Python warning
  of category `eyeo.AccessNotCheckedWarning`. Nothing of this happens on Linux and macOS.
- Lists in `EYEO_PATH`, `EYEO_KEY_PATH` and `EYEO_UNLOCK_FILE` are separated by `;` instead of `:`.
- In PowerShell the first line of the quick start is `$env:EYEO_UNLOCK = 'house=a string you choose'`,
  and `eyeo exec` runs a program directly, so use one that exists there in place of `sh -c`.
- `eyeo link` needs the right to create symbolic links. An ordinary Windows account does not have it unless
  Developer Mode is on or the shell is elevated; without it `eyeo link` stops with exit 5 and changes nothing.

On every platform, one trailing line ending (LF or CRLF) is dropped from a value piped into
`eyeo set ... -` and from an unlock file. Section 10 of SPEC.md has the full list, including what
the file lock guarantees on each system.

## Tests

    python test_eyeo.py             # unittest; every test isolates the home directory and EYEO_* in a temp dir
    python -O test_eyeo.py          # the same with assertions stripped: the module does not rely on them
    python tools/make_vectors.py    # regenerate vectors.json, the test vectors for ports (SPEC.md, section 8)
