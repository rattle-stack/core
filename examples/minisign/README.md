# minisign-verify

Checks a download against its [minisign](https://jedisct1.github.io/minisign/) signature.

```sh
minisign_verify PUBLIC_KEY "SIGNATURE TEXT" < file

minisign_verify RWSGOq2NVecA2UPNdBUZykf1CCb147pkmdtYxgb3Ti+JO/wCYvhbAb/U \
    "$(cat zig-0.17.1.tar.xz.minisig)" < zig-0.17.1.tar.xz
```

| Exit code | Meaning |
|---|---|
| 0 | The signature is right for the bytes on standard input. The trusted comment was printed |
| 1 | It is not. Nothing was printed |
| 2 | Not two arguments, a malformed key or signature file, a failed read or write, or an input of 2^64 bytes or more |

There is no error message: only the exit code tells. The signature file is an argument, so the program opens
no file. The program holds 65536 bytes of the input at a time.
[`stack_minisig`](../../minisig/README.md) lists what it accepts as a key and as a signature file.

## What is proved

The contract of [`main`](src/main.rt) is about the program's arguments and its system calls. The
[definitions](specs/Lib.antt) are short.

- **Exit code 0:** The arguments are a well-formed key and signature file. Every byte of standard input was
  read, up to a read that returned 0, and no read failed. The key ids match, the algorithm is `ED`, the
  signature is right for the BLAKE2b-512 hash of the bytes that were read, and the global signature is right
  for the trusted comment. After that the whole trusted comment and a newline were written to standard output,
  and there was no other call.
- **Exit code 1:** The arguments are well formed and all input was read in the same way, but the signature is
  not right for it. There was no write.
- **Exit code 2:** The arguments are not a key and a signature file, and there was no call. Or the last call
  failed, or was a write that took nothing. Or the input has 2^64 bytes or more.
- **At every moment,** also if the program is stopped halfway: it has only read from standard input, or the
  signature was right for the whole input and it is writing the trusted comment. So nothing is ever printed
  before everything has passed.
- The program does not panic.

## What is not proved

- That Ed25519 signatures are hard to forge, or that BLAKE2b is collision resistant.
- That the Ed25519 formulas are the group law of the curve.
- That the key belongs to whom you think. Get it from a place you trust, not from beside the download.
- That the program ends. It waits for the end of its input.
- Anything about timing.
- That the file stays the same after it was read. The proof is about the bytes that came in on standard
  input. If someone else can write to the file, check a copy that they cannot change.
- That Linux does what Rattle's standard library says of its system calls. The proof takes that as given.

The Ed25519 check uses the equation with the factor 8, so a key or signature with a point of small order may
be judged differently by another verifier. **Nothing here is audited.**

## Get it

The [0.21.0 release](https://github.com/rattle-stack/core/releases/tag/v0.21.0) has the built program for x86-64
Linux on a processor with AVX2. It is one file and needs no library. Core's public checks built it, proved it
and ran the tests below on that same file.

```sh
curl -fLO https://github.com/rattle-stack/core/releases/download/v0.21.0/minisign_verify-x86_64-linux
curl -fLO https://github.com/rattle-stack/core/releases/download/v0.21.0/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
chmod +x minisign_verify-x86_64-linux
```

If you would rather not trust our build, make your own.

## Build

On a [Linux proof host](../../README.md#build-and-check), from the Core root:

```sh
bazel --ignore_all_rc_files build --override_module="rattle=$RATTLE_HOME/rattle" //examples/minisign:minisign_verify
```

The executable is called `minisign_verify`. The cases for the format and the signatures are in
[`minisig/tests`](../../minisig/tests).

Then run it on files signed here with test keys, with [`check.py`](tests/check.py). Core's checks also give it
Zig's download with and without a changed bit, and files signed by the `minisign` program, whose verdict must agree.

```sh
python3 -B examples/minisign/tests/check.py bazel-bin/examples/minisign/minisign_verify
```
