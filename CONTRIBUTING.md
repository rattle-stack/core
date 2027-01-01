# Contributing to RattleStack Core

Start with the [roadmap](https://github.com/rattle-stack/core/issues/9) or
[an issue for new contributors](https://github.com/rattle-stack/core/issues?q=is%3Aissue%20is%3Aopen%20label%3A%22good%20first%20issue%22).
If a task already has an owner, an independent example or review can still help.

A useful first contribution can be a single input. What should a packet
reader return when the last byte is missing? Try the
[split-frame example](examples/stream/README.md) and tell us where the
caller’s next step is unclear.

## Try a check without installing Rattle

From the repository root with Python 3.11 or newer, on Linux or a Mac:

```sh
python3 -B ci/quick.py          # every library, in about half a minute
python3 -B ci/quick.py hex      # one library, or several names
```

Each library has a Python model in `tests/reference.py`. It works out the expected
values on its own and compares them with the ones in the Rattle test program. Every
pull request runs the same command.

For a small patch, add a boundary case to the
[binary reference inputs](binary/tests/reference.py). Use
`python3 -B binary/tests/reference.py --emit` to preview the expected
fixture, then update [cases.rt](binary/tests/src/cases.rt) and rerun the
check. The Python check compares expected values. The Rattle executable
tests the library itself.

## Change a library

Start with a caller. Show one successful call and one boundary case,
including what must stay unchanged. If the public contract changes,
explain which callers are affected. A tiny incorrect implementation that
the old contract would allow makes a useful [negative control](binary/tests/wrong/src/lib.rt).

With the [Linux toolchain](README.md#build-and-check) ready, run
`bash verify.sh` for the libraries and their consumers. For a binary
change, also run `bash binary/tests/negative.sh`. Check that the intended
proof goal fails. A setup error cannot establish that.

## No Linux machine?

Proofs need x86-64 Linux, a processor with AVX2 and about 16 GB of memory. If you don't
have that, send the pull request anyway and say that you could not run the proofs. We run
them before we merge, and post the result on your pull request.

## Share your change

[Open an issue](https://github.com/rattle-stack/core/issues/new/choose)
with the smallest example, or send a pull request with the observed result.
Mention the commands you tried and any checks you could not run. A docs
fix or a boundary case is welcome even without a local proof build.
