# age_decrypt

Decrypts a file that [age](https://age-encryption.org) encrypted to an X25519 recipient (`age1...`).

```sh
age_decrypt 3< key.txt < secret.txt.age > secret.txt
```

`key.txt` is the file that `age-keygen` writes. It comes in on descriptor 3. It is not an argument, since other
users of a machine can often see those.

| Exit code | Meaning |
|---|---|
| 0 | The whole file was right, and all of its text was written |
| 1 | The file was refused. Nothing was written |
| 2 | The key file is not one, or a read or write failed. If anything was written, it is the start of the right text |

There is no error message: only the exit code tells.

**Nothing is written before the whole file has passed.** The age program writes each chunk of 64 KiB once that
chunk is right, so a file that was cut short or damaged further on can leave a part of its text behind. This
program holds the file and its text in memory instead, so it needs memory for the file several times
over: 506 MB for a file of 100 MB.

We tried both on a file of 300,000 bytes with its last byte missing. Both exit with 1. age 1.1.1 had written
262,144 bytes by then, and this program none.

It takes one identity, no passphrase and no armor. [`stack_age`](../../age/README.md) lists what it accepts.

## What is proved

The contract of [`main`](src/main.rt) is about the program's system calls. The [definitions](specs/Lib.antt)
are short.

- **Exit code 0:** The program read all of descriptor 3 and then all of standard input, each up to a read that
  returned 0. The first is a key file with one identity. The second is an age header that opens for that
  identity, with a right MAC, then a nonce, then chunks that each have a right tag for their place, of which
  the last is marked as the last. All of the text was then written to standard output.
- **Any other exit code:** Nothing was written, or the text was right, a part of it was written, and the last
  call failed or took nothing.
- **At every moment,** also if the program is stopped halfway: it has only read from those two, or the whole
  file has passed and it is writing the text. There is no other call.
- The program does not panic.

## What is not proved

- That X25519, HKDF, HMAC and ChaCha20-Poly1305 are hard to break.
- That a file that gets exit code 1 is really damaged. That right files are accepted is tested.
- Who made the file. Anyone with your public recipient can encrypt to it.
- That the program ends. It waits for the end of both inputs.
- Anything about timing, or about what stays in memory. The program does not erase the key or the text.
- That Linux does what Rattle's standard library says of its system calls. The proof takes that as given.
- That there is enough memory. If there is not, the program stops.

**Nothing here is audited.** Do not protect real secrets with it.

## Get it

The [0.26.0 release](https://github.com/rattle-stack/core/releases/tag/v0.26.0) has the built program for x86-64
Linux on a processor with AVX2. It is one file and needs no library. Core's public checks built it, proved it
and ran the tests below on that same file.

```sh
curl -fLO https://github.com/rattle-stack/core/releases/download/v0.26.0/age_decrypt-x86_64-linux
curl -fLO https://github.com/rattle-stack/core/releases/download/v0.26.0/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
chmod +x age_decrypt-x86_64-linux
```

If you would rather not trust our build, make your own.

## Build and test

On a [Linux proof host](../../README.md#build-and-check), from the Core root:

```sh
bazel --ignore_all_rc_files build --override_module="rattle=$RATTLE_HOME/rattle" //examples/age:age_decrypt
python3 -B examples/age/tests/check.py bazel-bin/examples/age/age_decrypt
```

[`check.py`](tests/check.py) runs the built program on 66 files of the [age test
suite](https://github.com/C2SP/CCTV/tree/main/age), and on files that it encrypts itself, then cuts short, reorders
or extends. Every refused file has to give no output at all. With `--age age` it also takes files from the
real `age` program, and both have to agree on which are right.
