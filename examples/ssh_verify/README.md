# ssh_verify

Checks an SSH signature of a file, as `ssh-keygen -Y sign` and `git commit -S` make it, against an `ssh-ed25519`
public key.

```sh
ssh_verify PUBLIC_KEY_LINE NAMESPACE SIGNATURE_TEXT < file

ssh_verify "$(cat id_ed25519.pub)" file "$(cat notes.txt.sig)" < notes.txt
```

**Read this before use.**

- **Nothing here is audited.**
- **Get the public key from a place you trust,** not from beside the file. The program can't know whose key it is.
- **The namespace says what the signature is for.** Give the one that you expect: `file` by custom for files, and
  `git` for commits. A signature for another one is refused.
- It reads no `allowed_signers` file, and no keys of other types, certificates or security keys.

## Exit codes

Every code but 0 comes with a message on standard error. Nothing ever goes to standard output.

| Exit code | Meaning |
|---|---|
| 0 | The signature is right for the bytes on standard input, this key and this namespace |
| 1 | It is not, or the third argument is no signature file. All input was read |
| 2 | There are not three arguments |
| 3 | A read failed, or the input has 2^64 bytes or more |
| 4 | The first argument is not the line of an `ssh-ed25519` public key |
| 5 | The namespace is empty or longer than 256 bytes |

With the codes 2, 4 and 5 the program reads nothing.

The key and the signature are arguments, so the program opens no file. Neither is secret. It hashes the input
with SHA-512 or SHA-256, whichever the signature file names, and holds 65536 bytes of it at a time.

[`stack_sshsig`](../../sshsig/README.md) lists which signature files and key lines are accepted, and where that
differs from `ssh-keygen`. One more thing matters here: `$(cat ...)` drops the newline at the end of a file, but
not a carriage return before it. So write `"$(tr -d '\r' < notes.txt.sig)"` for a file with Windows line ends.

## A signed git commit

Git signs the commit object without its `gpgsig` header, in the namespace `git`. This takes the two apart and
checks the commit `HEAD`. It needs `perl`.

```sh
commit=$(git rev-parse HEAD)
header='\A((?:.+\n)*?)gpgsig (.*\n(?: .*\n)*)'
signature=$(git cat-file commit "$commit" |
  perl -0777 -ne "if (/$header/) { \$s = \$2; \$s =~ s/^ //mg; print \$s }")
git cat-file commit "$commit" | perl -0777 -pe "s/$header/\$1/" |
  ssh_verify "$(cat id_ed25519.pub)" git "$signature"
```

A commit without a signature gives exit code 1. So does one in a repository that uses SHA-256 for its object names,
since the header has another name there. The proof is about `ssh_verify` and not about these lines of shell, which
are only tested. A right signature says that the key signed this commit object. The object names its files and its
parents by their hashes, mostly SHA-1, and nothing here looks at those.

## What is proved

The contract of [`main`](src/main.rt) is about the program's arguments and its system calls. The
[definitions](specs/Lib.antt) are short. "Right" means `Verifies` in
[`stack_sshsig`](../../sshsig/specs/Defs.antt), which is written from OpenSSH's description of the format.

- **Exit code 0:** There are three arguments, and the first is the line of a public key. Every byte of standard
  input was read, up to a read that returned 0, and no read failed. The third argument is a signature of those
  bytes by that key for the namespace in the second. There was no other call.
- **Exit code 1:** All of this is so, except that the third argument is no such signature, with neither hash
  algorithm.
- **Exit code 2:** There are not three arguments, and nothing was read.
- **Exit code 3:** The last read gave an error, or the input has 2^64 bytes or more.
- **Exit code 4:** The first argument is the line of no public key, and nothing was read.
- **Exit code 5:** The namespace is empty or has more than 256 bytes, and nothing was read.
- **What goes to standard error** is the message of the exit code, or the start of it if a write fails. It is one
  of five fixed texts, so nothing in it comes from an argument or the input.
- **At every moment,** also if the program is stopped halfway: it has only read from standard input, or it is
  writing the message. There is no other call.
- The program does not panic.

## What is not proved

- That Ed25519 signatures are hard to forge, or that two inputs with the same hash are hard to find.
- That the Ed25519 formulas are the group law of the curve.
- That the key belongs to whom you think.
- That the program ends. It waits for the end of its input.
- Anything about timing.
- That the file stays the same after it was read. The proof is about the bytes that came in on standard input. If
  someone else can write to the file, check a copy that they cannot change.
- That Linux does what Rattle's standard library says of its system calls. The proof takes that as given.

The Ed25519 check uses the equation with the factor 8, so it accepts a few signatures that `ssh-keygen` refuses.
Only the owner of the key can make those.

## Get it

The [0.17.0 release](https://github.com/rattle-stack/core/releases/tag/v0.17.0) has the built program for x86-64
Linux on a processor with AVX2. It is one file and needs no library. Core's public checks built it, proved it
and ran the tests below on that same file.

```sh
curl -fLO https://github.com/rattle-stack/core/releases/download/v0.17.0/ssh_verify-x86_64-linux
curl -fLO https://github.com/rattle-stack/core/releases/download/v0.17.0/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
chmod +x ssh_verify-x86_64-linux
```

If you would rather not trust our build, make your own.

## Build and test

On a [Linux proof host](../../README.md#build-and-check), from the Core root:

```sh
bazel --ignore_all_rc_files build --override_module="rattle=$RATTLE_HOME/rattle" //examples/ssh_verify:ssh_verify
python3 -B examples/ssh_verify/tests/check.py bazel-bin/examples/ssh_verify/ssh_verify
bash examples/ssh_verify/tests/negative.sh
```

[`check.py`](tests/check.py) gives the built program the recorded signature files and key lines of
[`sshsig/tests`](../../sshsig/tests), and files of many sizes that it signs itself with throwaway test keys, with
both hash algorithms. Each run has to give the expected exit code and message. If `git`, `perl` and `ssh-keygen` are
there, it also runs the lines of shell above, as they stand here, on commits in a throwaway repository, and has to
agree with `git verify-commit`.

| Option | |
|---|---|
| `--ssh-keygen ssh-keygen` | Also signs files with that program and fresh keys in a temporary folder. Both have to agree on those, and on changed ones |
| `--large` | Also checks a file of 256 MiB with each hash, and prints the time and the memory |
| `--skip-closed-input` | Leaves out the run without a standard input. Under an emulator, that descriptor may be open anyway |

The negative control takes a read that fails for the end of the input. The prover has to refuse it, at that one
place.
