# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.1.2] - UNRELEASED

### Added

- On Windows, eyeo now says that it does not set or check who can read key files, unlock files
  and files written by `reveal --out`. Where it sets or checks a file mode on Linux and macOS --
  creating a key, loading a key file, reading an unlock file, writing a `reveal --out` file -- it
  prints a notice on stderr, once per run, that points to the files' access control list (ACL).
  `eyeo doctor` reports `"permissions_checked": false` there. In the library the notice is a
  warning of the new category `eyeo.AccessNotCheckedWarning`. Nothing else changes on Windows,
  and nothing changes on Linux and macOS.

## [0.1.1] - 2026-12-03

### Changed

- One name for one thing: the README and the built-in guide now say "unlock string" everywhere;
  some places used another word for it. No command, option, environment variable or file field
  was renamed, and stores and key files from 0.1.0 work unchanged.
- README: a link to the package on PyPI; the links to the other documents are full URLs, so they
  also work on the PyPI page. The package metadata carries the project links.
- README, "What it is not": eyeo does not get around an administrator's policy that stops an AI
  tool from reading certain directories or file types.
- The test suite derives keys at a low cost that exists only inside the tests, so it runs faster.
  The cost eyeo writes into a new key file, and the range it accepts, are unchanged.

## [0.1.0] - 2026-12-02

First public version.

### Added

- Hidden values inside ordinary JSON files: one encrypted string per value (AES-256-GCM), the rest
  of the file stays plain data that any program can parse.
- Reading shows `eyeo:hidden` in place of a hidden value (`ls`, `show`, `get`); `reveal` is the one
  command that prints the plaintext.
- `set`, `hide`, `import`, `del` to put values into a store, hide the ones already there, and
  remove them.
- `exec`: run a command with secrets in its environment; the values are blanked out of its output.
- `mask`: a filter that replaces known secret values in text.
- `doctor`: proves that every hidden value still decrypts, printing counts only.
- Key policies: an unlock string (the default for a new key; the key file alone decrypts nothing),
  a guard that asks for an explicit acknowledgement before a reveal, or none.
- `rekey` to move a store from one key to another in one atomic write; `policy` to show a key's
  policy and turn the guard on or off.
- Linux, macOS and Windows, Python 3.10+.
- A Python library in the same single file (`import eyeo`).
