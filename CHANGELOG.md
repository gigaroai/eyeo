# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.1.0] - unreleased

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
