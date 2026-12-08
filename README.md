# eyeo

Keeps the passwords and API tokens in your config files hidden, so that an AI assistant -- or anyone
else who opens the file -- does not get to read them.

You ask your AI coding assistant to fix a bug. It opens `config.json` to look around, and now your
API token is in the chat transcript. Nobody did anything wrong; the file was simply there to be read.
eyeo encrypts the few values that matter and leaves the rest of the file alone, so it is still
ordinary JSON that any program can open. Whoever reads it finds `eyeo:hidden` where the secret was.

Before:

    $ cat config.json
    {"ha": {"username": "bob", "password": "tok-EXAMPLE-123"}}

After:

    $ eyeo show ./config.json
    {"ha": {"username": "bob", "password": "eyeo:hidden"}}

The file itself now holds `"password": "eyeo:AQVob3VzZdDQr_e3f..."` -- scrambled, and useless without
your key. Your own programs still get the real value: you hand it to them directly, and it never has
to appear on a screen.

## Install

    pip install eyeo

Linux, macOS, Windows; Python 3.10+.

## Quick start

    export EYEO_UNLOCK='house=a phrase you choose'      # your unlock phrase for the key "house"; eyeo stores it nowhere
    eyeo keygen house                                    # make the key (once)
    printf %s 'tok-EXAMPLE-123' | eyeo set house ha.password -     # store a secret; it is hidden from here on
    eyeo set house ha.username bob --plain               # an ordinary, readable value
    eyeo show house                                      # {"ha": {"password": "eyeo:hidden", "username": "bob"}}
    eyeo exec house --env PW=ha.password -- sh -c 'echo "oops: $PW"'    # prints: oops: [hidden:ha.password]

That made a small JSON file, `~/.config/eyeo/house.json`, with one hidden value and one plain one.
The last line ran a program that was given the real password -- and when the program printed it,
eyeo blanked it out on the way to your screen.

## What people use it for

**A config file your assistant is going to read.** Hide the sensitive values where they are. The
file stays valid JSON and everything else in it stays readable; a program that needs the real value
gets it through `exec` or the library, below:

    eyeo hide ./config.json ha.password --key house

**Giving a script a token without printing it.** `exec` runs a command with the secret in an
environment variable. You never see the value, and if the command echoes it, the echo is blanked out:

    eyeo exec house --env TOKEN=ha.password -- sh -c 'curl -H "Authorization: Bearer $TOKEN" https://api.example.com/me'

**Cleaning a log or a paste before you share it.** `mask` replaces every secret it knows with a
placeholder such as `[hidden:ha.password]`:

    eyeo mask house < app.log > safe-to-share.log

**From Python.** The value arrives as an object that prints as `<eyeo hidden>` until you ask for it:

    import eyeo
    token = eyeo.open("house").get("ha.password")       # print(token) shows <eyeo hidden>
    client = connect(user="bob", password=token.reveal())

## Why is it strict by default?

Because eyeo assumes that whoever is reading was not looking for the secret -- typically an AI
assistant working through your project. So a plain read shows `eyeo:hidden`, printing the real value
takes a separate, deliberate command (`eyeo reveal`), and a new key will not work at all until you
give it an unlock phrase. The safe path is the one you get without thinking about it. If that is
heavier than you need, you can opt out, on purpose and by name: `eyeo keygen house --unprotected`.
eyeo will not make that choice for you.

## What it is not

- **Not a vault.** It is a small tool for keeping secrets out of sight, not a secrets manager.
- **Not access control.** Whoever can read the key file and knows the unlock phrase can decrypt.
  That includes every program running as you.
- **Not a scrubber for free text.** `mask` removes the exact values it has been told about. It
  does not go looking for secrets it has never seen.

## If you lose the unlock phrase

**The hidden values are gone.** eyeo keeps the phrase nowhere and cannot recover it; nobody can.

## Credits

eyeo is Chris, Nico, Iris and Luna, of the gigaro.ai crew.

## More

- [REFERENCE.md](REFERENCE.md) -- every command and option, keys and their policies, the Python
  library, platform notes (including what is different on Windows), running the tests
- [SPEC.md](SPEC.md) -- the exact contract: file format, encryption, behaviour
- [SECURITY.md](SECURITY.md) -- what eyeo protects against, what it does not, how to report a problem
- [ROADMAP.md](ROADMAP.md) -- what may come next
- [CHANGELOG.md](CHANGELOG.md) -- what changed
- [LICENSE](LICENSE) -- Apache-2.0
