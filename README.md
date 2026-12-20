# RattleStack Core

Small Rattle libraries for binary protocols. Depend on one target or compose both. Each library has its own contracts and automatic proof configuration.

| Bazel target | Rattle crate | Purpose |
| --- | --- | --- |
| `//bytes:stack_bytes` | [stack_bytes](bytes/src/lib.rt) | Read and write 16-bit unsigned words in wire order |
| `//spans:stack_spans` | [stack_spans](spans/src/lib.rt) | Clip ranges, consume complete frames and split bounded byte spans |

Neither library depends on the other. [The frame example](examples/frame/src/lib.rt) combines them. [The round-trip example](examples/roundtrip/src/lib.rt) uses only bytes.

## Use just one library

With adjacent checkouts named `core` and `my_app`, declare this in `my_app/MODULE.bazel`:

```python
module(name = "my_app")

bazel_dep(name = "rattle")
bazel_dep(name = "rattlestack_core")
local_path_override(module_name = "rattlestack_core", path = "../core")
```

Then in the consuming package's `BUILD.bazel`:

```python
load("@rattle//bazel:rules.bzl", "rattle_library")

rattle_library(
    name = "my_app",
    deps = ["@rattlestack_core//bytes:stack_bytes"],
)
```

Now `src/lib.rt` can import `use stack_bytes::read_be;`. A module checkout contains all the source, but the dependency graph of this target excludes `stack_spans`. These packages currently share the repository revision. The [standalone example](examples/standalone/) demonstrates this layout.

## What the contracts promise

The byte-order API takes two `u8` values and returns a `u16`, or takes a word and returns the two encoded bytes. For example, `read_be(0x12, 0x34)` yields 4660. The round-trip consumer asks Rattle to prove both decoding-after-encoding identities for every word.

The span API uses half-open intervals and `u32` offsets. Choose the function that matches the handling of a short buffer.

| Call | Result | Meaning |
| --- | --- | --- |
| `clipped_end(6, 5, 10)` | `10` | The exclusive end stops at capacity |
| `take_exact(6, 5, 10)` | `(6, 0)` | A short read leaves the cursor unchanged |
| `take_exact(6, 4, 10)` | `(10, 4)` | An exact fit consumes the last four bytes |
| `split_lengths(6, 10, 5)` | `(4, 0)` | A long prefix consumes the entire span |

To distinguish a successful request for zero from a short read, compare the consumed count with the requested count.

## Build and check

Use the pinned development container on x86-64 Linux with AVX2 and at least 16 GiB of memory, or set `RATTLE_HOME` to the directory containing a built `rattle/MODULE.bazel`. The workflow uses a checksum-pinned community distribution of Anthropic’s research preview.

```sh
bash verify.sh
bash examples/standalone/check.sh
bash examples/standalone/negative.sh
```

The last command checks a deliberately incorrect consumer. It reads a big-endian field as little-endian. The check requires the open `returns-clause-wire` goal for `wrong_order`. A setup error or a silent pass fails this control.

For incremental checks of the two libraries and two examples, run `bash verify.sh --trial`. Set `RATTLE_JOBS=1` to reduce the number of concurrent Bazel actions. The proof checker can still use multiple threads and requires substantial RAM.

For fast feedback on one crate, run:

```sh
bazel run --override_module="rattle=$RATTLE_HOME/rattle" //bytes:stack_bytes.dev
```

An incremental trial checks local goals. Complete builds also check dependencies. See [Rattle's trust model](https://github.com/anthropics/rattle#security-considerations). Use the preview only for reviewed research code.
