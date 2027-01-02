# log_check

Checks that an entry is in a public log, from a proof file and the log's public key. The log is one that signs
[checkpoints](https://c2sp.org/tlog-checkpoint), and the proof file is a
[`tlog-proof`](https://c2sp.org/tlog-proof). It needs no network.

```sh
log_check KEY ORIGIN PROOF_TEXT < entry

log_check "$(cat log.key)" log.example/one "$(cat entry.tlog-proof)" < entry
```

- `KEY` is the key as logs publish it, `name+hash+base64`, a verifier key of the
  [signed-note](https://c2sp.org/signed-note) page.
- `ORIGIN` is the whole first line that the log's checkpoints have. It is often the key's name, but not always. For
  sum.golang.org the name is `sum.golang.org` and the origin is `go.sum database tree`.

**Read this before use.**

- **Nothing here is audited.**
- **It does not notice a log that shows different trees to different people.** Exit code 0 is about the tree of the
  one checkpoint in the proof file. To find out whether others see the same tree, compare checkpoints with them.
- **Extra signatures in the checkpoint are not checked.** It checks the one of `KEY` and ignores the others, right or
  wrong, as long as their lines are well formed. That includes those of witnesses, and the ML-DSA-44 signature
  that Go's own command now also demands from sum.golang.org.
- **Get the key and the origin from a place you trust,** not from beside the proof file.
- **That an entry is in a log does not make it true.** And a checkpoint may be old: the program does not look at
  its age.

## Exit codes

Every code but 0 comes with a message on standard error. Nothing ever goes to standard output.

| Exit code | Meaning |
|---|---|
| 0 | The entry on standard input is in the log of the signed checkpoint, at the index in the proof file |
| 1 | The checkpoint is signed, but the proof does not show that. All input was read |
| 2 | There are not three arguments |
| 3 | A read failed, or the input is too long for SHA-256: 2^61 - 1 bytes or more |
| 4 | The first argument is not an Ed25519 verifier key |
| 5 | The third argument is not a proof file, or is longer than 131071 bytes |
| 6 | The key did not sign the checkpoint in the proof file, it is no checkpoint, or it has another origin |

With the codes 2, 4, 5 and 6 the program reads nothing.

## The entry

The entry is every byte of standard input, as it is. Its leaf hash is the one of
[RFC 9162](https://www.rfc-editor.org/rfc/rfc9162#section-2.1.1): the SHA-256 of a byte 0 and the entry. The program
hashes the input in pieces and holds 65536 bytes of it at a time, so the entry need not fit in memory.

Each log says what its entries are, and one more newline makes another entry. The entry for a Go module in
sum.golang.org is its two lines of `go.sum`, with the newline at the end of each.

## The proof file

```text
c2sp.org/tlog-proof@v1
extra ZXh0cmEgZGF0YQ==
index 3
(one line of Base64 for each hash of the path, the one nearest to the entry first)

(the signed checkpoint)
```

The line `extra` may be missing. The page leaves some things open, and this program has limits of its own:

| Input | Decision |
|---|---|
| The extra data | Ignored, but it has to be right Base64. It may be empty. **No signature covers it**, and exit code 0 says nothing of it |
| The index | Digits without leading zeros, below 2^64 |
| Base64 without padding, or with an unused bit set | Refused. Each value has one text |
| More than 64 hashes | Refused. No log with fewer than 2^64 entries needs more |
| No newline at the end | One is added, since `$(cat ...)` drops it |
| Windows line ends | Refused. Write `"$(tr -d '\r' < entry.tlog-proof)"` |
| More than 131071 bytes | Refused. Linux with pages of 4 KiB does not let one argument have more |

[`stack_checkpoint`](../../checkpoint/README.md) lists which keys and checkpoints are accepted.

sum.golang.org does not hand out such files. It has the parts: the record, its index, the signed checkpoint and the
tiles with the hashes. [`check.py`](tests/check.py) makes one from a recorded answer.

## What is proved

The contract of [`main`](src/main.rt) is about the program's arguments and its system calls. The definitions are in
[`specs/Lib.antt`](specs/Lib.antt), and the format of the proof file is in [`specs/Defs.antt`](specs/Defs.antt).

- **Exit code 0:** There are three arguments: the text of a key, an origin, and a proof file with an index, a path
  and a note. The key signed the note, which is a checkpoint with this origin. Every byte of standard input was
  read, up to a read that returned 0, and no read failed. The path leads from the input to the root of the
  checkpoint. And **every** list of entries that has the size and the root of the checkpoint has the input at that
  index, counted from 0, or else two different strings with the same SHA-256 exist. There was no other call.
- **Exit code 1:** The arguments are as above and all input was read, but the path does not lead from it to the root.
  So this is not the path that RFC 9162 gives for any log with that size and root and the input at that index: an
  honest proof is never refused.
- **Exit code 2:** There are not three arguments.
- **Exit code 3:** The last read gave an error, or the input with the byte 0 has 2^61 bytes or more.
- **Exit code 4:** The first argument is the text of no key.
- **Exit code 5:** The third argument is a proof file for no index, path and note, or has more than 131071 bytes.
- **Exit code 6:** The note in the proof file is no checkpoint with this origin that the key signed.
- **With 2, 4, 5 and 6,** nothing was read.
- **What goes to standard error** is the message of the exit code, or the start of it if a write fails. It is one
  of six fixed texts, so nothing in it comes from an argument or the input.
- **At every moment,** also if the program is stopped halfway: it has only read from standard input, or it is
  writing the message. There is no other call.
- The program does not panic.

A text is a proof file for at most one index, path and note. That is `proof_unique` in
[`proofs/Parts.antt`](proofs/Parts.antt).

## What is not proved

- That Ed25519 signatures are hard to forge, or that two strings with the same SHA-256 are hard to find.
- That the Ed25519 formulas are the group law of the curve.
- That the key belongs to the log you think, or that the log shows everyone the same tree.
- That the program ends. It waits for the end of its input.
- Anything about timing.
- That a file stays the same after it was read. The proof is about the bytes that came in on standard input.
- That Linux does what Rattle's standard library says of its system calls. The proof takes that as given.

## Get it

The [0.24.0 release](https://github.com/rattle-stack/core/releases/tag/v0.24.0) has the built program for x86-64
Linux on a processor with AVX2. It is one file and needs no library. Core's public checks built it, proved it
and ran the tests below on that same file.

```sh
curl -fLO https://github.com/rattle-stack/core/releases/download/v0.24.0/log_check-x86_64-linux
curl -fLO https://github.com/rattle-stack/core/releases/download/v0.24.0/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
chmod +x log_check-x86_64-linux
```

If you would rather not trust our build, make your own.

## Build and test

On a [Linux proof host](../../README.md#build-and-check), from the Core root:

```sh
bazel --ignore_all_rc_files build --override_module="rattle=$RATTLE_HOME/rattle" //examples/log_check:log_check
python3 -B examples/log_check/tests/check.py bazel-bin/examples/log_check/log_check
bash examples/log_check/tests/negative.sh
```

[`check.py`](tests/check.py) runs the built program on the recorded entry of sum.golang.org in
[`checkpoint/tests`](../../checkpoint/tests), on the cases of that library, and on small logs that a model in Python
makes with throwaway test keys. It also runs it on altered ones, with every byte of a proof file changed in turn.
Each run has to give the exit code of the model and the message for it.

| Option | |
|---|---|
| `--large` | Also checks an entry of 256 MiB, and prints the time and the memory |
| `--skip-closed-input` | Leaves out the run without a standard input. Under an emulator, that descriptor may be open anyway |

The negative control hashes the entry without the byte 0 in front of it. With that, the bytes that an inner node of
the tree is the hash of would pass as an entry. The prover has to refuse it, at that one place.
