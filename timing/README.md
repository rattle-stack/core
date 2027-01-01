# Does the running time depend on a secret?

A proof in this repository says what a function returns. It does not say how long the function
takes, and a cryptography library can return the right bytes and still give its key away through
its running time. This folder tests the compiled programs for that.

Each folder here is a small program that calls one library with a 32-byte secret, as the key, the
message or both. [`trace.py`](trace.py) runs the program under Valgrind with six different secrets
and lists every instruction address and every memory address in order. The test passes only when

- the six lists are the same, so no jump and no memory address depended on the secret, and
- no division ran in a library, since many processors divide some numbers faster than others.

Three programs leak on purpose: [`leaky_jump`](leaky_jump/src/main.rt) stops at the first
difference, [`leaky_index`](leaky_index/src/main.rt) looks a secret up in a table, and
[`leaky_divide`](leaky_divide/src/main.rt) divides by one. The check fails unless all three are
caught. A failure names the function and the last instruction before the lists part:

```text
timing_leaky_jump: secret 'ones': a jump depends on it in timing_leaky_jump::main, after 3052
```

## Would it notice?

A test that passes can also be a test that can't fail. So we broke 23 libraries in 52 ways that keep
every answer right and leak: a table, a branch on a secret bit, a comparison that stops early. Each
of the 52 is caught by the program of its own library. They were release builds without proofs, made
with Preview 4 of the Rattle Foundation's compiler. Three were missed at first, and the programs now have
inputs for them:

- **X25519's check for an all-zero secret**, if it stops at the first byte that is not zero. The other
  side's key is now one that gives some of the six secrets a first byte of zero.
- **Poly1305's last reduction**, if it is a branch. One of the six now gives a sum of exactly 2^130 - 5.
- **The comparison of a webhook signature that is not the last of its list**, if it stops early. One of the lists now
  has another entry behind the signature.

The field reductions of X25519 and Ed25519 have the same kind of rare case, and no program here
reaches it. In the source they have no branch.

Saad Fikri found the first blind spot of this kind, in
[programs like these](https://github.com/rattle-foundation/rattle/pull/1541) for another library.

## Run it

On Linux with Rattle, Bazel, Python 3, binutils and Valgrind:

```sh
bash timing/check.sh
```

CI runs it on every change to main, on builds made with their proofs. The comparison starts at
`main`. The startup code before it never reads the secret, and on Linux its number of steps can change
from run to run.

## What it does not show

This is a test, not a proof. It covers the lengths and the six secrets that ran, in the build that
ran, for x86-64. It does not cover instructions other than division whose time depends on their
operands, caches shared with other programs, speculation, power use, or secrets that stay in
memory afterwards. The libraries have not been audited.

## Add a library

Copy a folder, rename the target to `timing_NAME`, and keep the marker constant as it is: the
script finds the secret by those 32 bytes. `main` should use the secret in every way a caller
would, and must not itself branch on a result that depends on it. Then break the library on purpose,
and see that the program is caught. An input that first differs from every secret at the same byte
hides an early exit.
