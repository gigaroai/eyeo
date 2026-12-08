# Roadmap

Things that may come. This is a list of ideas, not a plan: no dates, no order, no promises.
[SPEC.md](SPEC.md) (section 11, "Not in v1") has the detail for most of them.

- **Line-ending handling configurable.** Today one trailing LF or CRLF is dropped from piped-in
  values and unlock files on every platform (SPEC.md, section 10.2). Make that a documented setting
  (keep / drop), default unchanged.
- **Stores that are not JSON**: YAML, TOML, .env. The value format is already safe for them.
- **Public-key mode**: write a hidden value without being able to read it back.
- **A shared store directory** for a team.
- **Ports** to other languages (npm, Rust), checked against `vectors.json`.
- **A packaged rule set for AI agents**, beyond the text that `eyeo hint` prints.
- **Padding** to hide the length of a value (today the ciphertext is as long as the plaintext).
- **A wrapped data key**, so that an unlock string can be changed without `rekey`.
- **`rekey` across many stores** in one command.
- **Windows file permissions**: set or check ACLs, where today the directory's permissions decide.
- **A command-line option for the scrypt parameters** of a new key (today: library only,
  `eyeo.keygen(..., kdf={...})`).
- **More `mask` match modes** (patterns, plug-ins), beyond `exact` and `substr`. Today `mask` finds a value only as
  written: a base64, URL-encoded or differently-cased copy of the same secret passes through.
