# Security

## What eyeo is for

eyeo is hygiene, not access control. It keeps sensitive values out of the places where they get
read by accident: a config file opened in an editor, printed by a tool, pasted into a ticket,
or read by an AI agent that was looking for something else. A plain read shows `eyeo:hidden`;
plaintext appears only when somebody asks for it by name (`reveal`).

## What it protects against

- A person, a tool or an AI agent reading a store file, or the output of `eyeo ls`, `eyeo show`,
  `eyeo get` and `eyeo doctor`, and coming across a secret they were not looking for.
- A store file that leaks on its own (a commit, a backup, a screenshot): the hidden values in it
  are AES-256-GCM ciphertext.
- A key file that leaks on its own, if the key was made with an unlock string (the default):
  the key file alone decrypts nothing. Somebody who has it can still test guesses of the unlock
  string, at the cost of one scrypt run per guess, so the string should not be a guessable one.
- A program run through `eyeo exec` echoing a secret it was given: the echo is replaced in its
  output (line by line, best effort).

## What it does not protect against

- Anyone who can read the key file and knows the unlock string, or who can read the key file of
  a key made with `--unprotected` or `--require ack`. They can decrypt. That includes every
  program running as you.
- A caller that asks for plaintext: `eyeo reveal`, `--values reveal`, `--ack`, or a program
  started with `eyeo exec` that sends the value somewhere. The guard (`ack`) stops the accidental
  reveal, not the deliberate one.
- Secrets in free text. `eyeo mask` replaces literal values it knows; it does not find secrets
  it was not told about, and it does not catch a value that is encoded, split across lines or
  glued to other letters (in the default `exact` mode).
- The length of a hidden value (the ciphertext is as long as the plaintext), the names of the
  keys in a store, and which values are hidden: all of that is readable by design.
- Other users of the machine, beyond what the file permissions give. On Linux and macOS eyeo
  creates its files with mode 0600 and warns about a key file others can read. On Windows it sets
  and checks nothing -- the permissions of the directory decide. It says so with a notice on stderr
  when it creates a key file or a `reveal --out` file, and in `eyeo doctor`'s report; it does not
  check or mention key files and unlock files when it reads them (SPEC.md, section 10).
- Memory, swap, shell history, process environments. A value handed to a program is in that
  program's environment for as long as it runs.

It is not a vault, not a secrets manager and not a replacement for one.

## Reporting a problem

If you find a way in which eyeo shows, logs or writes a hidden value without being asked to, or
a weakness in the value format or the key derivation (SPEC.md, sections 2 and 9), please report
it through the repository's Security tab ("Report a vulnerability", GitHub private vulnerability
reporting). Please do not open a public issue for a vulnerability.

Please include the eyeo version (`eyeo --version`), the platform, and the smallest sequence of
commands that shows the problem. Do not include real secrets.

eyeo is an open-source project maintained on a best-effort basis. No response time, fix or
support is promised; the no-warranty terms of the Apache-2.0 licence apply (see LICENSE).
