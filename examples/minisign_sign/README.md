# minisign-sign

Signs a file for [minisign](https://jedisct1.github.io/minisign/), and checks the signature before it writes it.

```sh
minisign_sign "TRUSTED COMMENT" 3< minisign.key < file > file.minisig

minisign -G -W -p minisign.pub -s minisign.key          # a key without a password
minisign_sign "version 1.2" 3< minisign.key < app.tar.gz > app.tar.gz.minisig
minisign -V -p minisign.pub -m app.tar.gz
```

Minisign's newest version makes another type of key unless you also give it `-E`. This program reads only the
Ed25519 type.

| Exit code | Meaning |
|---|---|
| 0 | The whole signature file was written |
| 1 | This comment cannot be signed: it is longer than 8192 bytes, or has a control character other than a tab |
| 2 | Not one argument, a key file that cannot be used, a failed read or write, or an input of 2^64 bytes or more |

There is no error message: only the exit code tells. The key comes in on descriptor 3. It is not an argument,
since other users of a machine can often see those. The program holds 65536 bytes of the input at a time, so
the file can be of any size. [`stack_minisig`](../../minisig/README.md#signing) lists which key files it reads.

## What is proved

The contract of [`main`](src/main.rt) is about the program's arguments and its system calls. The
[definitions](specs/Lib.antt) are short.

- **Exit code 0:** The key file and every byte of standard input were read, up to a read that returned 0.
  The program wrote one signature file, all of it and nothing else. It is the file that the format gives for
  that key, the BLAKE2b-512 hash of what was read, and the comment.
- **The signature is right.** It passes the same definition that
  [`minisign_verify`](../minisign/README.md) is proved against, for the public key that belongs to the secret
  key. This needs no assumption about the curve, because the program checks it before it writes.
- **Any other exit code:** Nothing was written, or a write failed.
- **At every moment,** also if the program is stopped halfway: it has only read, or it is writing that file.
- The program does not panic.

A version that left the first signature out of what the second one covers does not meet this contract. We tried
it, and the proof fails at that line.

## What is not proved

- That Ed25519 signatures are hard to forge, or that BLAKE2b is collision resistant.
- Anything about timing. The program does not erase the key from memory.
- Which exit code a given mistake has. The [tests](tests/check.py) cover that.
- That the program ends. It waits for the end of its input.
- That Linux does what Rattle's standard library says of its system calls. The proof takes that as given.

A key without a password is only as safe as the file it is in. **Nothing here is audited. Do not sign
releases that people rely on with it.**

## Get it

The [0.11.0 release](https://github.com/rattle-stack/core/releases/tag/v0.11.0) has the built program for x86-64
Linux on a processor with AVX2. It is one file and needs no library. Core's public checks built it, proved it
and ran the tests below on that same file.

```sh
curl -fLO https://github.com/rattle-stack/core/releases/download/v0.11.0/minisign_sign-x86_64-linux
curl -fLO https://github.com/rattle-stack/core/releases/download/v0.11.0/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
chmod +x minisign_sign-x86_64-linux
```

If you would rather not trust our build, make your own.

## Build and test

On a [Linux proof host](../../README.md#build-and-check), from the Core root:

```sh
bazel --ignore_all_rc_files build --override_module="rattle=$RATTLE_HOME/rattle" //examples/minisign_sign:minisign_sign
python3 -B examples/minisign_sign/tests/check.py bazel-bin/examples/minisign_sign/minisign_sign
```

Ed25519 has no random choice in it, so each key, comment and input has one right file. The test compares every
byte with a Python model. Core's checks also compare with the file that the `minisign` program makes, and give
ours to `minisign` and to `minisign_verify`.
