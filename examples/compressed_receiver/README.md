# Receive a compressed telemetry batch

A field logger stores one-byte readings in runs. Its radio can split a
batch across reads or deliver several batches together. The receiver
accepts **one complete batch at a time**. It checks every run against
the remaining output space before it writes the first reading.

The [frame](../../frames/README.md) format starts with a two-byte big-endian length
counting the compressed payload only. Each [run](../../rle/README.md)
is a nonzero count and a sample byte. Zero is a valid sample. An empty
payload is a heartbeat.

## Retry a split batch

```rust
use compressed_receiver::receive;

let mut samples = [0xccu8; 6];
let (retry, missing, waiting) = receive(&[0, 4, 3, 65], 0, 4, false, &mut samples);
let wire = [0u8, 4, 3, 65, 2, 66];
let (next, written, status) = receive(&wire, retry, 4, true, &mut samples);
```

The wire limit is four compressed bytes. The writable slice has space
for six expanded samples. Pass a shorter slice to set a smaller output
limit without changing the wire limit.

| Retained bytes in hex | Output space | Result | Destination after the call |
| --- | --- | --- | --- |
| `00 04 03 41` | 6 | `(0, 0, NEED_MORE)` | `cc cc cc cc cc cc` |
| `00 04 03 41 02 42` | 4 | `(0, 0, OUTPUT_LIMIT)` | `cc cc cc cc` |
| `00 04 03 41 02 42` | 6 | `(6, 5, COMPLETE)` | `41 41 41 42 42 cc` |

The completed sample sequence is `AAABB`. Read only
`samples[..written]`. The [executable caller](tests/src/main.rt)
continues with a batch of two zero samples, an empty heartbeat and a
clean end of stream.

## Decide what to retain

`receive(wire, cursor, wire_limit, eof, samples)` returns
`(next, written, status)`. Offsets are absolute within the retained
wire slice. Set `eof` only when no more input can arrive.

* `COMPLETE` advances past one frame. Discard bytes before `next` after
  consuming the batch. If you compact the buffer, reset the cursor to
  zero. A heartbeat consumes its two header bytes and writes no samples.
* `NEED_MORE` keeps the original cursor. Retain the header and all
  available payload bytes. Retry when more data arrives.
* `OVERSIZED` rejects the declared compressed length as soon as the
  header is complete. `TRUNCATED` reports EOF inside a header or body.
  `END_OF_STREAM` means no bytes remain at EOF. `INVALID_CURSOR` means
  the cursor is past the retained buffer.
* `MALFORMED` (6) rejects an odd payload length or a zero run count.
  `OUTPUT_LIMIT` (7) means the caller's destination is too small.
  Retry with a larger destination only if the application allows it.

Every unsuccessful call leaves the cursor and every destination byte
unchanged. Stop or choose an explicit recovery policy on terminal errors.
Retrying unchanged input without addressing the error makes no progress.

The [receiver](src/lib.rt) checks framing before inspecting any run, then
checks the payload length is even. For an even payload, the first bad
count or excessive expansion in wire order wins. A run can never borrow
a value byte from the next frame. Validation uses constant extra space.
The second pass expands only a batch that has passed the first.

## Check the example

From the Core root, run the [Python reference](tests/reference.py) to
check the [generated cases](tests/src/cases.rt) and every split point of
364 short batches. Add `--emit` to inspect the fixture.

```sh
python3 -B examples/compressed_receiver/tests/reference.py
```

With [the Linux toolchain](../../README.md#build-and-check) ready, build
and run all 58 cases. A nonzero result identifies the first failing case.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //examples/compressed_receiver/tests:receiver_cases
bash examples/compressed_receiver/negative.sh
```

The [AnTT definitions](specs/Lib.antt) describe the expansion length of
each prefix and the exact output from applying its runs to the initial
destination. The [loop invariants](proofs/Invariants.antt) connect the
validation and write passes to these definitions. The
[deliberate error](wrong/src/lib.rt) publishes a sample too early. Even
though the cursor stays put on rejection, the negative check requires
the destination-preservation goal `returns-clause-unchanged` to remain open.

## Try the public release in a separate project

```sh
bash examples/compressed_receiver/check_release.sh
```

The script creates a fresh project, prints its location and uses the
[published Core 0.3.0 ZIP](https://github.com/rattle-stack/core/releases/tag/v0.3.0).
The only direct Core dependencies are frames and RLE. The check requires
the full Core dependency set to contain exactly frames, binary, bytes and
RLE. The first Bazel build may fetch dependencies.

For an offline preview, choose a new directory and run
`bash examples/compressed_receiver/check_release.sh --prepare-only ../receiver-client`.
This writes the project and its pinned module declaration without
downloading or compiling anything.
