# Retry a split frame

A stream can deliver a message in pieces. Here each frame begins with a
two-byte big-endian payload length. When the payload is incomplete,
keep the header so the next call can read the same length again.

[Reader](src/lib.rt) · [15 executable cases](tests/src/main.rt) · [Deliberate mistake](wrong/src/lib.rt)

## One message across two reads

A caller has already consumed a tag byte, `63` in hex. The frame begins
at offset 1. Each row shows the **entire buffer retained so far**.

| Buffered bytes in hex | Cursor | Result `(next, size, complete)` | Caller action |
| --- | --- | --- | --- |
| `63 00` | 1 | `(1, 0, false)` | Wait for the second header byte |
| `63 00 02 41` | 1 | `(1, 0, false)` | Keep the header and the first payload byte |
| `63 00 02 41 42 00 00` | 1 | `(5, 2, true)` | Consume the payload `41 42` |
| `63 00 02 41 42 00 00` | 5 | `(7, 0, true)` | Accept the complete empty frame |

```rust
let (retry, _, ready) = read_frame(&[99, 0, 2, 65], 1);
let (next, size, complete) = read_frame(&[99, 0, 2, 65, 66], retry);
```

The first call returns `(1, 0, false)`. The second returns `(5, 2, true)`.
Inspect the flag before accessing the payload, even when the length is zero.

## What the contract covers

For any `usize` cursor, the reader succeeds exactly when the header and
declared payload fit. A successful read returns the advertised length
and the exclusive end, bounded by the slice. A failed read preserves the
cursor and returns length zero. The implementation checks the remaining
capacity before adding the length. The test cases include `usize::MAX`.

This function reads one frame boundary in an existing slice. The caller
owns buffering, any size limits for the application and its end-of-stream
policy. At end of stream, an incomplete message may need to be reported
as truncated.

## Try this in a new project

Install [Rattle Init](https://pypi.org/project/rattle-init/) in a Python 3.11+
virtual environment. The [Bazel-only setup](../../README.md#pin-core-from-github)
works without the CLI too.

```sh
python3 -m pip install "rattle-init==0.3.0"
rattle-init messages --with binary
cd messages
rattle-lock --check
rattle-check --dry-run
```

Use [the reader](src/lib.rt) as the contents of the new project's
`src/lib.rt`. The starter already has the dependency on `stack_binary` and
the required proof tactic. Run `rattle-check` on a trusted
[Linux toolchain](../../README.md#build-and-check).

## Reproduce the checks in Core

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //examples/stream/tests:stream_cases
bash examples/stream/negative.sh
```

The executable returns zero on success or the number of the first failed
case. The negative control skips two bytes after an incomplete payload.
For `00 02 41` this would leave the caller at offset 2, inside the frame.
The check requires exactly the open `returns-clause-retry` goal.
