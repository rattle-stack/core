# age_encrypt

Encrypts a file to an [age](https://age-encryption.org) X25519 recipient (`age1...`). The
[`age`](https://github.com/FiloSottile/age) program opens it, and so does [`age_decrypt`](../age/).

```sh
age_encrypt 3< recipient.txt < secret.txt > secret.txt.age
```

`recipient.txt` has one recipient, which `age-keygen -y key.txt` prints. Lines before it that start with `#` are
skipped. It comes in on descriptor 3. In bash, `3<<< age1...` works too.

| Exit code | Meaning |
|---|---|
| 0 | The whole age file was written |
| 1 | Nothing can be encrypted to that recipient, since the shared secret would be zero. Nothing was written |
| 2 | The recipient file is not one, a read or write failed, or the kernel gave no random bytes. If anything was written, it is the start of a right file |

There is no error message: only the exit code tells.

The program holds the text and the file in memory: 631 MB for a text of 100 MB.

## What is proved

The contract of [`main`](src/main.rt) is about the program's system calls. The [definitions](specs/Lib.antt)
are short.

- **Exit code 0:** The program read all of descriptor 3, which was a recipient file, and all of standard
  input. Then it asked the kernel once for 64 random bytes and got them. What it wrote is the age file for
  that recipient, that text and those bytes: 32 are the ephemeral secret, 16 the file key and 16 the nonce.
  So no random byte is used for two things, or made in another way.
- **The recipient can open it.** That file decrypts to the text, by the definition that `age_decrypt` is proved
  against, for the identity of that recipient. This has one condition, which the contract names: that X25519
  gives both sides the same secret. That is a fact about the curve, and nothing here proves it.
- **Any other exit code:** Nothing was written, or a part of a right file was written, and the last call failed
  or took nothing.
- **At every moment,** also if the program is stopped halfway: it has only read from those two, and then
  asked for random bytes, or it is writing that file. There is no other call.
- The program does not panic.

## What is not proved

- That X25519, HKDF, HMAC and ChaCha20-Poly1305 are hard to break.
- That the kernel's random bytes are random. The contract says only that they came from `getrandom`.
- That every right recipient is accepted. That is tested.
- That the program ends. It waits for the end of both inputs.
- Anything about timing, or about what stays in memory. The program does not erase the keys or the text.
- That Linux does what Rattle's standard library says of its system calls. The proof takes that as given.
- That there is enough memory. If there is not, the program stops.

An age file does not say who made it. Sign it if that matters.

**Nothing here is audited.** Do not protect real secrets with it.

## Get it

The [0.11.0 release](https://github.com/rattle-stack/core/releases/tag/v0.11.0) has the built program for x86-64
Linux on a processor with AVX2. It is one file and needs no library. Core's public checks built it, proved it
and ran the tests below on that same file.

```sh
curl -fLO https://github.com/rattle-stack/core/releases/download/v0.11.0/age_encrypt-x86_64-linux
curl -fLO https://github.com/rattle-stack/core/releases/download/v0.11.0/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
chmod +x age_encrypt-x86_64-linux
```

If you would rather not trust our build, make your own.

## Build and test

On a [Linux proof host](../../README.md#build-and-check), from the Core root:

```sh
bazel --ignore_all_rc_files build --override_module="rattle=$RATTLE_HOME/rattle" //examples/age_encrypt:age_encrypt
python3 -B examples/age_encrypt/tests/check.py bazel-bin/examples/age_encrypt/age_encrypt
```

[`check.py`](tests/check.py) encrypts texts of 0 to 200,000 bytes and decrypts them with the Python model in
[`age/tests`](../../age/tests/reference.py). It changes every character of a recipient in turn, and tries
recipients of small order. With `--age age` it also makes keys with the real `age` program, which has to open
what this program writes.
