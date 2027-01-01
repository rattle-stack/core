# minisign-sign

Signs a file for [minisign](https://jedisct1.github.io/minisign/), and checks the signature before it writes it.

```sh
minisign_sign "TRUSTED COMMENT" 3< minisign.key < file > file.minisig
minisign_sign "TRUSTED COMMENT" 3< minisign.key 4< password.txt < file > file.minisig   # a key with a password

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
| 3 | The key has a password, and descriptor 4 did not give one as below |
| 4 | The password is wrong, or the key file is damaged. Nobody can tell which |
| 5 | The key's password asks for a cost above 2^20 |
| 6 | There is not enough memory for the key's password |

Every code but 0 comes with a message on standard error. The key comes in on descriptor 3. It is not an argument,
since other users of a machine can often see those. The program holds 65536 bytes of the input at a time, so
the file can be of any size. [`stack_minisig`](../../minisig/README.md#signing) lists which key files it reads.

**Read this before use.**

- **Nothing here is audited.** Do not sign releases that people rely on with it.
- **The proofs cover the output, not timing** or other side channels.
- **The key, the password and scrypt's memory stay in memory.** The program does not erase them.
- **scrypt's memory accesses depend on the password,** by design. Someone who can watch the memory accesses of
  your machine can learn about the password. See [`stack_scrypt`](../../scrypt/README.md).

## A key with a password

`minisign -G` protects the secret key with a password unless you give it `-W`. The program reads that password
from descriptor 4, and only if the key has one. The file has one line. One newline at its end is dropped and is
not a part of the password. Everything else is, spaces too. The program refuses an empty line, a second line and
a carriage return, so a file with Windows line ends does not work.

The program does not ask for the password on the terminal. In bash, the shell can do that, without a file and
without an argument that others see:

```bash
read -rsp 'Password: ' p; echo >&2
minisign_sign "version 1.2" 3< minisign.key 4< <(printf %s "$p") < app.tar.gz > app.tar.gz.minisig
unset p
```

**A key that minisign made needs about 1 GiB of memory.** The key file says how much. The program reads that
first, and refuses a cost above 2^20, the one that minisign uses, before it reads the password or takes the
memory. Exit code 6 means that the system refused to give the memory. Linux often promises memory that it does not
have, and then stops the program later, without a message.

## What is proved

The contract of [`main`](src/main.rt) is about the program's arguments and its system calls. The
[definitions](specs/Lib.antt) are short.

- **Exit code 0:** The key file and every byte of standard input were read, up to a read that returned 0. If the
  key has a password, all of descriptor 4 was read in between, and the password there opens the key file, at a cost
  up to 2^20. If it has none, descriptor 4 was not read.
  The program wrote one signature file, all of it and nothing else. It is the file that the format gives for
  that key, the BLAKE2b-512 hash of what was read, and the comment.
- **The signature is right.** It passes the same definition that
  [`minisign_verify`](../minisign/README.md) is proved against, for the public key that belongs to the secret
  key. This needs no assumption about the curve, because the program checks it before it writes.
- **Exit codes 1, 3, 4, 5 and 6:** Nothing was written to standard output.
- **Exit code 2:** The same, or a write of the signature file failed.
- **Exit code 3:** The key file is a protected one, with a cost up to 2^20.
- **Exit code 4:** The key file is a protected one, and the checksum is wrong after decryption with the password.
- **Exit code 5:** The key file is a protected one, and its cost is above 2^20. Descriptor 4 was not read.
- **What goes to standard error** is the message of the exit code, or the start of it if a write fails. Nothing in
  it comes from a file or an argument.
- **At every moment,** also if the program is stopped halfway: it has only read, or it is writing that file, or it
  is writing that message.
- The program does not panic.

A version that left the first signature out of what the second one covers does not meet this contract. We tried
it, and the proof fails at that line.

## What is not proved

- That Ed25519 signatures are hard to forge, or that BLAKE2b is collision resistant.
- Anything about timing, or that a cost above the limit is refused before the work starts. The
  [code](../../minisig/src/protected.rt) shows that order.
- Which of the codes 1, 2 and 6 a given mistake has. The [tests](tests/check.py) cover 1 and 2, and with `--large`
  also 6.
- That the program ends. It waits for the end of its input.
- That Linux does what Rattle's standard library says of its system calls. The proof takes that as given.

A key without a password is only as safe as the file it is in.

## Get it

The [0.16.0 release](https://github.com/rattle-stack/core/releases/tag/v0.16.0) has the built program for x86-64
Linux on a processor with AVX2. That version does not read keys with a password. It is one file and needs no library. Core's public checks built it, proved it
and ran the tests below on that same file.

```sh
curl -fLO https://github.com/rattle-stack/core/releases/download/v0.16.0/minisign_sign-x86_64-linux
curl -fLO https://github.com/rattle-stack/core/releases/download/v0.16.0/SHA256SUMS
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

The keys with a password in the test are cheap ones that the model makes. `--large` adds a
[published key](../../minisig/tests/VECTORS.txt) at minisign's usual cost, and the same key in too little memory. With
`--minisign` too, it also signs with a protected key that `minisign` makes. It needs Linux and 1 GiB.
