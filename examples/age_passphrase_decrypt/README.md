# age_passphrase_decrypt

Decrypts a file that [age](https://age-encryption.org) encrypted with a passphrase (`age -p`), or that
[`age_passphrase_encrypt`](../age_passphrase_encrypt/) did.

```sh
age_passphrase_decrypt 3< passphrase.txt < secret.txt.age > secret.txt
```

**Read this before use.**

- **Nothing here is audited.** Do not protect real secrets with it.
- **The proofs cover the output, not timing** or other side channels.
- **scrypt's memory accesses depend on the passphrase,** by design. Someone who can watch the memory accesses
  of your machine can learn about the passphrase. See [`stack_scrypt`](../../scrypt/README.md).

## The passphrase

It comes in on descriptor 3, and not as an argument, since other users of a machine can often see those.
The file has one line. One newline at its end is dropped and is not a part of the passphrase. Everything else
is, spaces too. The program refuses an empty line, a second line and a carriage return, so a file with Windows
line ends does not work.

The program does not ask for a passphrase on the terminal, and it cannot turn off the terminal's echo. In bash,
the shell can do that, without a file and without an argument that others see:

```bash
read -rsp 'Passphrase: ' p; echo >&2
age_passphrase_decrypt 3< <(printf %s "$p") < secret.txt.age > secret.txt
unset p
```

## Exit codes

Every code but 0 comes with a message on standard error.

| Exit code | Meaning | Written to standard output |
|---|---|---|
| 0 | The whole file was right, and all of its text was written | The text |
| 1 | The passphrase is wrong, or the header is damaged. Nobody can tell which | Nothing |
| 2 | Descriptor 3 did not give a passphrase as above | Nothing |
| 3 | A read or a write failed | Nothing, or the start of the right text |
| 4 | There is not enough memory for the file's work factor | Nothing |
| 5 | The input is not an age file for a passphrase, or it is armored. Decode it first | Nothing |
| 6 | The file's work factor is above 2^20 | Nothing |
| 7 | The passphrase is right, but what follows the header is damaged or cut short | Nothing |

`> secret.txt` is the shell's work: it makes an empty file before the program starts, also if the program
then refuses.

## Memory and the limit

The file says how much memory scrypt needs for it: 2^N KiB, for a work factor of 2^N. `age -p` uses 2^18,
which is 256 MiB. This program accepts up to 2^20, which is 1 GiB. It reads the number first and refuses a
larger one before it takes the memory or starts scrypt. The limit in the `age` program is 2^22, so a file
with 2^21 or 2^22, which `age -p` never makes, opens there and not here.

The file and its text are in memory too, since nothing is written before the whole file has passed. The `age`
program writes each chunk of 64 KiB once that chunk is right.

Exit code 4 means that the system refused to give the memory. Linux often promises memory that it does not have,
and then stops the program later, without a message.

## What is proved

The contract of [`main`](src/main.rt) is about the program's system calls. The [definitions](specs/Lib.antt)
are short.

- **Exit code 0:** The program read all of descriptor 3 and then all of standard input, each up to a read that
  returned 0. The first is a passphrase file. The second is an age header that opens for that passphrase, with
  a work factor up to 2^20 and a right MAC, then a nonce, then chunks that each have a right tag for their place, of
  which the last is marked as the last. All of the text was then written to standard output.
- **Exit codes 1, 2, 4, 5, 6 and 7:** Nothing was written to standard output.
- **Exit code 3:** The same, or the whole file had passed, a part of its text was written, and the last write
  failed or took nothing.
- **Exit code 1:** The passphrase opens no header that the file starts with, to any file key.
- **Exit code 5:** The file does not start with a header for a passphrase.
- **Exit code 6:** The file starts with a well-formed header that asks for more than 2^20.
- **Exit code 7:** The passphrase does open the header.
- **What goes to standard error** is the message of the exit code, or the start of it if a write fails. It is
  one of seven fixed texts, so nothing in it comes from the passphrase or the file.
- **At every moment,** also if the program is stopped halfway: it has only read from those two, or the whole
  file has passed and it is writing the text, or it is writing the message. There is no other call.
- The program does not panic.

## What is not proved

- That scrypt, HKDF, HMAC and ChaCha20-Poly1305 are hard to break, or that a passphrase is hard to guess.
- That a file that gets exit code 7 is really damaged, or that exit code 4 comes only from a lack of memory.
  That right files are accepted is tested.
- That the limit is checked before scrypt starts. The contract does not speak of time. It is tested.
- Who made the file. Anyone with the passphrase can make one.
- That the program ends. It waits for the end of both inputs.
- Anything about what stays in memory. The program does not erase the passphrase, the keys, scrypt's memory or the
  text.
- That Linux does what Rattle's standard library says of its system calls. The proof takes that as given.
- That there is enough memory for the file and its text. If there is not, the program stops.

## Get it

The [0.14.0 release](https://github.com/rattle-stack/core/releases/tag/v0.14.0) has the built program for x86-64
Linux on a processor with AVX2. It is one file and needs no library. Core's public checks built it, proved it
and ran the tests below on that same file.

```sh
curl -fLO https://github.com/rattle-stack/core/releases/download/v0.14.0/age_passphrase_decrypt-x86_64-linux
curl -fLO https://github.com/rattle-stack/core/releases/download/v0.14.0/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
chmod +x age_passphrase_decrypt-x86_64-linux
```

If you would rather not trust our build, make your own.

## Build and test

On a [Linux proof host](../../README.md#build-and-check), from the Core root:

```sh
bazel --ignore_all_rc_files build --override_module="rattle=$RATTLE_HOME/rattle" \
  //examples/age_passphrase_decrypt:age_passphrase_decrypt
python3 -B examples/age_passphrase_decrypt/tests/check.py \
  bazel-bin/examples/age_passphrase_decrypt/age_passphrase_decrypt
bash examples/age_passphrase_decrypt/tests/negative.sh
```

[`check.py`](tests/check.py) runs the built program on the 25 files of the [age test
suite](https://github.com/C2SP/CCTV/tree/main/age) whose names start with `scrypt`, and on files that the Python
model in [`agepass/tests`](../../agepass/tests/reference.py) writes. One of those has the work factor of
`age -p`. Others are cut short, reordered, extended, or have one wrong bit, at every byte in turn. Each run has to give
the expected exit code and message, and every refused file no output at all.

With `--large` it also opens a file with a work factor of 2^20, and checks exit code 4. With `--age age` it takes
files from the real `age -p`, and both programs have to agree on which are right. `age` asks for the passphrase on a
terminal, so the script gives it one.

The negative control accepts a file that lost its last chunks. The prover has to refuse it, at that one
place.
