# Contributing to RattleStack Core

Start with the [roadmap](https://github.com/rattle-stack/core/issues/9) or
[an issue for new contributors](https://github.com/rattle-stack/core/issues?q=is%3Aissue%20is%3Aopen%20label%3A%22good%20first%20issue%22).
If a task already has an owner, an independent example or review can still help.

A useful first contribution can be a single input. What should a packet
reader return when the last byte is missing? Try the
[split-frame example](examples/stream/README.md) and tell us where the
caller’s next step is unclear.

## Try a check without installing Rattle

From the repository root with Python 3.11 or newer, run the check closest
to your change.

| Area | Command |
| --- | --- |
| [ASCII parsing](ascii/README.md) | `python3 -B ascii/tests/reference.py` |
| [Binary readers](binary/README.md) | `python3 -B binary/tests/reference.py` |
| [Packet writers](binary/README.md) | `python3 -B binary/tests/writer/reference.py` |
| [Strided byte ranges](spans/src/lib.rt) | `python3 -B spans/tests/reference.py` |
| [Bounded search](text/README.md) | `python3 -B text/tests/reference.py` |
| [UTF-8](text/README.md) | `python3 -B text/tests/utf8/reference.py` |
| [Frame boundaries](frames/README.md) | `python3 -B frames/tests/reference.py` |
| [Byte queues](queue/README.md) | `python3 -B queue/tests/reference.py` |
| [Run-length encoding](rle/README.md) | `python3 -B rle/tests/reference.py` |
| [Matrix transforms](matrix/README.md) | `python3 -B matrix/tests/reference.py` |
| [Vector math](linear/README.md) | `python3 -B linear/tests/reference.py` |
| [Reciprocal square root](math/README.md) | `python3 -B math/tests/reference.py` |
| [Source archives and registry metadata](ci/test_registry.py) | `python3 -B -m unittest discover -s ci` |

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

## Share your change

[Open an issue](https://github.com/rattle-stack/core/issues/new/choose)
with the smallest example, or send a pull request with the observed result.
Mention the commands you tried and any checks you could not run. A docs
fix or a boundary case is welcome even without a local proof build.
