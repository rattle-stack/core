# age_passphrase_encrypt

Encrypts a file with a passphrase, in the format that [`age -p`](https://age-encryption.org) writes. `age -d`
opens it, and so does [`age_passphrase_decrypt`](../age_passphrase_decrypt/).

```sh
age_passphrase_encrypt 3< passphrase.txt < secret.txt > secret.txt.age
```

**Read this before use.**

- **Nothing here is audited.** Do not protect real secrets with it.
- **The passphrase has to be strong.** Anyone who has the file can try passphrases on their own machines. The
  program refuses only an empty one.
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
read -rsp 'Again: ' again; echo >&2
[ "$p" = "$again" ] && age_passphrase_encrypt 3< <(printf %s "$p") < secret.txt > secret.txt.age
unset p again
```

## Exit codes

Every code but 0 comes with a message on standard error.

| Exit code | Meaning | Written to standard output |
|---|---|---|
| 0 | The whole age file was written | The file |
| 2 | Descriptor 3 did not give a passphrase as above | Nothing |
| 3 | A read or a write failed | Nothing, or the start of a right file |
| 4 | There are not 256 MiB of memory for scrypt | Nothing |
| 5 | The kernel gave no random bytes | Nothing |

The codes that both programs have mean the same, except 5.

## The work factor

It is 2^18, as in `age -p`, and there is no option for another. scrypt needs 256 MiB for it, and so does
everyone who opens the file or tries a passphrase. The text and the file are in memory too.

Exit code 4 means that the system refused to give the memory. Linux often promises memory that it does not have,
and then stops the program later, without a message.

## What is proved

The contract of [`main`](src/main.rt) is about the program's system calls. The [definitions](specs/Lib.antt)
are short.

- **Exit code 0:** The program read all of descriptor 3, which was a passphrase file, and all of standard
  input. Then it asked the kernel once for 48 random bytes and got them. What it wrote is the age file for
  that passphrase, that text and those bytes, with the work factor 2^18: 16 are the salt, 16 the file key and 16
  the nonce. So no random byte is used for two things, or made in another way.
- **The same passphrase opens it.** That file decrypts to the text, by the definition that
  `age_passphrase_decrypt` is proved against. Each program has its own copy of that definition, `Decrypts` in
  `specs/Lib.antt`, in the same words. No condition is attached.
- **Exit codes 2, 4 and 5:** Nothing was written to standard output.
- **Exit code 3:** The same, or a part of a right file was written, and the last write failed or took nothing.
- **What goes to standard error** is the message of the exit code, or the start of it if a write fails. It is
  one of four fixed texts, so nothing in it comes from the passphrase or the text.
- **At every moment,** also if the program is stopped halfway: it has only read from those two, and then
  asked for random bytes, or it is writing that file, or it is writing the message. There is no other call.
- The program does not panic.

## What is not proved

- That scrypt, HKDF, HMAC and ChaCha20-Poly1305 are hard to break, or that a passphrase is hard to guess.
- That the kernel's random bytes are random. The contract says only that they came from `getrandom`.
- That every right passphrase file is accepted, or that exit code 4 comes only from a lack of memory. The first is
  tested.
- That the program ends. It waits for the end of both inputs.
- Anything about what stays in memory. The program does not erase the passphrase, the keys, scrypt's memory or the
  text.
- That Linux does what Rattle's standard library says of its system calls. The proof takes that as given.
- That there is enough memory for the text and the file. If there is not, the program stops.

An age file does not say who made it. Anyone with the passphrase can make one.

## Get it

The [0.14.0 release](https://github.com/rattle-stack/core/releases/tag/v0.14.0) has the built program for x86-64
Linux on a processor with AVX2. It is one file and needs no library. Core's public checks built it, proved it
and ran the tests below on that same file.

```sh
curl -fLO https://github.com/rattle-stack/core/releases/download/v0.14.0/age_passphrase_encrypt-x86_64-linux
curl -fLO https://github.com/rattle-stack/core/releases/download/v0.14.0/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
chmod +x age_passphrase_encrypt-x86_64-linux
```

If you would rather not trust our build, make your own.

## Build and test

On a [Linux proof host](../../README.md#build-and-check), from the Core root:

```sh
bazel --ignore_all_rc_files build --override_module="rattle=$RATTLE_HOME/rattle" \
  //examples/age_passphrase_encrypt:age_passphrase_encrypt
python3 -B examples/age_passphrase_encrypt/tests/check.py \
  bazel-bin/examples/age_passphrase_encrypt/age_passphrase_encrypt
bash examples/age_passphrase_encrypt/tests/negative.sh
```

[`check.py`](tests/check.py) encrypts texts of 0 to 200,000 bytes. The Python model in
[`agepass/tests`](../../agepass/tests/reference.py) takes the salt, the file key and the nonce out of each file, writes the
file again with them, and has to get the same bytes. With `--decrypt` and the path of
`age_passphrase_decrypt`, that program has to open each file too, and with `--age age` the real `age`. `age` asks
for the passphrase on a terminal, so the script gives it one.

The negative control uses the random bytes of the file key as the nonce too. The prover has to refuse it, at
that one place.
