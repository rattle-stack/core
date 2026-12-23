# Read and write length-prefixed frames

A frame has a two-byte big-endian length followed by that many payload
bytes. The length excludes the header. Set a limit appropriate for your
application, up to 65,535 payload bytes. No operation allocates memory
or copies the payload.

Use `//frames:stack_frames` in Core or
`@rattlestack_core//frames:stack_frames` from
[a separate project](../README.md#use-just-one-library). This target
uses [stack_binary](../binary/) and, through it, stack_bytes.

## Encode a header and retry a split message

The first byte below belongs to an outer protocol. After the tag are two
reserved header bytes and the payload `AB`.

```rust
use stack_frames::{read_frame, write_header};

let mut packet = [0xaau8, 0, 0, b'A', b'B'];
let (payload, written) = write_header(&mut packet, 1, 2, 64);
let (retry, announced, partial) = read_frame(&packet[..4], 1, 64, false);
let (next, size, status) = read_frame(&packet, retry, 64, true);
```

The writer stores `00 02` and returns `(3, true)`. The first read sees
only `A` and returns `(1, 2, NEED_MORE)`. Retain the header and payload
bytes. Once `B` arrives, retry at offset 1. The final read returns
`(5, 2, COMPLETE)`. The payload is in the half-open range `[3, 5)`.

## Interpret a read

`read_frame(data, cursor, limit, eof)` returns `(next, size, status)`.
Only `COMPLETE` advances the cursor. The size is the advertised length
whenever both header bytes are present, otherwise zero. Always check the
status before taking a payload slice.

| Status | Code | Meaning and next step |
| --- | --- | --- |
| `COMPLETE` | 0 | The payload fits and respects the limit. Consume `data[cursor + 2..next]` and try the next frame at `next`. |
| `NEED_MORE` | 1 | The stream is open. Keep the bytes from the original cursor and retry after more input arrives. |
| `OVERSIZED` | 2 | The length exceeds the limit. Reject it as soon as the header is complete, even if the payload is short. |
| `TRUNCATED` | 3 | The stream ended with one header byte or only part of an allowed payload. Report an incomplete message. |
| `END_OF_STREAM` | 4 | The cursor is exactly at the end and no more bytes can arrive. Stop cleanly. |
| `INVALID_CURSOR` | 5 | The cursor lies beyond the retained slice. Check the offset before retrying. |

Set `eof` only when the stream has ended. A full frame is accepted even
at EOF. A zero-length frame consumes two bytes. For example, at EOF
`00 00` gives `(2, 0, COMPLETE)` from offset zero, then
`(2, 0, END_OF_STREAM)` from offset two.

The caller manages buffering. If you discard consumed bytes and keep only
the incomplete frame, retry at zero in the shortened buffer. A retry with
unchanged input and status will make no progress.

## Write a length

`write_header(data, cursor, size, limit)` accepts a `usize` payload length
and a `u16` limit. If two header bytes fit and the length is within the
limit, it changes only those bytes and returns `(cursor + 2, true)`.
On a short buffer or an excessive length, it returns `(cursor, false)`
and preserves every byte, even at `usize::MAX`.

The writer reserves no payload space. You may send the header and payload
separately. If both are in one packet, ensure that the payload fits
before sending it.

## Run the checks

From the Core root, check the [Python reference](tests/reference.py)
offline. It compares all 65,536 legal lengths with an independent byte
encoding and exercises truncation, retry and size limits. Use `--emit`
to print the [generated fixtures](tests/src/cases.rt).

```sh
python3 -B frames/tests/reference.py
```

On the [Linux proof host](../README.md#build-and-check), check the
[consumer](tests/src/main.rt) and [negative control](tests/wrong/src/lib.rt).

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //frames/tests:frame_vectors
bash frames/tests/negative.sh
```

The consumer asks Rattle to prove a write/read round trip whenever an
allowed payload and its header fit. The executable checks 62 cases and
returns the first failure number, or zero on success. The incorrect
caller reports EOF during a temporary pause after one header byte. The
negative check requires exactly the open `returns-clause-waiting` goal.
