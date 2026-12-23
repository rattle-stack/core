<a href="https://github.com/rattle-stack"><img src=".github/brand/banner.png" width="100%" alt="RattleStack Core · Rattle libraries for binary data and vector math"></a>

[**Find a library**](https://rattle-stack.github.io/registry/#/?kind=library) · [Examples](examples/) · [Build](#build-and-check) · [Roadmap](https://github.com/rattle-stack/core/issues/9) · [Contribute](CONTRIBUTING.md)

# RattleStack Core

[![Verify libraries](https://github.com/rattle-stack/core/actions/workflows/verify.yml/badge.svg)](https://github.com/rattle-stack/core/actions/workflows/verify.yml)

Six [Rattle](https://github.com/anthropics/rattle) libraries for binary protocols and numerical work. Choose only the targets you use. Each includes its public contracts, source and AnTT proofs.

| Bazel target | Use it for | Other Core dependencies |
| --- | --- | --- |
| [`//ascii:stack_ascii`](ascii/) | Parse decimal and hexadecimal digits and keep the last valid number on overflow | None |
| [`//binary:stack_binary`](binary/) | Read 16-bit and 32-bit words from byte slices without advancing on a short read | bytes |
| [`//linear:stack_linear`](linear/) | 2D and 3D dot products, cross products, squared lengths and normalization | math |
| [`//math:stack_math`](math/) | IEEE reciprocal square roots for f32 and f64, with a two-step f32 approximation | None |
| [`//bytes:stack_bytes`](bytes/src/lib.rt) | Encode and decode words from individual wire bytes | None |
| [`//spans:stack_spans`](spans/src/lib.rt) | Clip ranges, consume complete frames and split bounded spans | None |

## Start a project

The [v0.2.0 release](https://github.com/rattle-stack/core/releases/tag/v0.2.0) is the source of record. The ZIP supplies the pin below. The matching `.tar.gz` is for Bazel registries that require a tarball. Each archive contains the same source, proofs, license and attribution. Use the checksum for the format you download.

Install the [RattleStack command-line tools](https://github.com/rattle-stack/tools/tree/main/init) into a Python 3.11+ virtual environment. Creating and previewing a project works offline after installation.

```sh
python3 -m pip install "rattle-init==0.4.0"
rattle-init --list
rattle-init packets --with binary
cd packets
rattle-lock
rattle-check --dry-run
```

The example depends on `binary`, which pulls in `bytes`. Try `rattle-add spans --dry-run` to preview adding another library. On [Linux with the toolchain](#build-and-check), run `rattle-check` in the project to fetch the pinned source and check the library. For an existing Bazel project, [add the pin directly](#pin-core-from-github).

The generated `rattle.lock` records your direct selection, the libraries it uses and the archive pin. Commit it alongside the Bazel files. After the first full build, commit `MODULE.bazel.lock` too. Use `rattle-check --locked` in CI to detect dependency changes. The [lockfile guide](https://github.com/rattle-stack/tools/blob/rattle-init-v0.4.0/init/CHECK.md#check-locked-dependencies) explains the scope of each check.

## Read a packet

```rust
use stack_binary::{read_u16_be, read_u16_le};

let packet = [0xa5u8, 0x12, 0x34, 0xcd, 0xab];
let (next, id, ok) = read_u16_be(&packet, 1);       // (3, 4660, true)
let (end, count, complete) = read_u16_le(&packet, next); // (5, 43981, true)
```

A truncated word returns the original cursor, zero and `false`. A zero word can be valid, so check the flag. The [compiled example](binary/tests/src/main.rt) also covers empty slices and a cursor at `usize::MAX`.

[Read a 16-bit message type and a 32-bit sequence number](binary/README.md) in this checkout. The 32-bit readers first shipped in Core 0.2.0.

[Retry a split frame](examples/stream/) shows how to preserve a length header when a message arrives in pieces. The example reads a real slice and handles consecutive frames, empty payloads and short reads.

## Keep a decimal length on overflow

An incoming length has reached `429496729`. Appending the digit 5 gives the largest unsigned 32-bit number. Appending 6 would exceed it. The [ASCII library](ascii/) preserves the previous value so the caller can report the bad field.

```rust
use stack_ascii::push_decimal_u32;

let (limit, ok) = push_decimal_u32(429496729, 53);  // (4294967295, true)
let (kept, valid) = push_decimal_u32(429496729, 54); // (429496729, false)
```

## Normalize a direction

```rust
use stack_linear::normalize2_f32;

let direction = normalize2_f32((3.0, 4.0)); // approximately (0.6, 0.8)
```

Normalization widens its intermediates to binary64 so even extreme finite binary32 inputs work. A zero or nonfinite input gives a zero vector. See the [operation and error checks](linear/README.md).

[The frame example](examples/frame/src/lib.rt) combines bytes and spans. The [round-trip example](examples/roundtrip/src/lib.rt) needs only bytes. The earlier [cursor example](examples/cursor/src/lib.rt) assumes the caller already fetched the bytes. Use `stack_binary` to read the buffer itself.

## Try inverse square root

```rust
use stack_math::{rsqrt_f32, rsqrt_f64, rsqrt_approx_f32};
```

For example, `rsqrt_f32(4.0)` returns 0.5. The reference operation rounds the square root and then the reciprocal. The approximation uses a bit estimate followed by two Newton updates on positive normal inputs. [Read the edge-case policy, accuracy evidence and proof limits](math/README.md).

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

### Pin Core from GitHub

Core is distributed as a [versioned source archive](https://github.com/rattle-stack/core/releases/tag/v0.2.0). Add the pin to the **root application’s** `MODULE.bazel`. Bazel ignores overrides in transitive modules.

```python
module(name = "consumer")

bazel_dep(name = "rattle")
bazel_dep(name = "rattlestack_core", version = "0.2.0")
archive_override(
    module_name = "rattlestack_core",
    urls = ["https://github.com/rattle-stack/core/releases/download/v0.2.0/rattlestack-core-0.2.0.zip"],
    sha256 = "6046e01d4efeeabf5bd38f8178f42a146f124529d7e615aabcec6f14aa5064d1",
    strip_prefix = "rattlestack-core-0.2.0",
)
```

Use `@rattlestack_core//binary:stack_binary` to depend on the readers or `@rattlestack_core//linear:stack_linear` for vectors. The ZIP contains all six crates but only selected targets and their dependencies enter the build. The [machine-readable catalog](https://github.com/rattle-stack/core/releases/download/v0.2.0/core.json) records targets, dependencies and source digests. Use the named ZIP rather than the automatic GitHub repository archives. Their contents and checksums differ.

To compare the release catalog with an existing generated project, download [core.json](https://github.com/rattle-stack/core/releases/download/v0.2.0/core.json) alongside `packets/`. Run these commands from the directory containing both.

```sh
rattle-add --catalog core.json --print binary
rattle-lock --project packets --check --catalog core.json
```

These commands inspect local data. Run the compiler for a proof verdict. The same tools work with [independently published modules](https://github.com/rattle-stack/tools/blob/rattle-init-v0.4.0/init/PACKAGES.md).

To inspect a consumer named `consumer`, run:

```sh
bazel query --override_module="rattle=$RATTLE_HOME/rattle" --noimplicit_deps 'deps(//:consumer)'
bazel build --override_module="rattle=$RATTLE_HOME/rattle" //:consumer
```

The standalone [BUILD.bazel](examples/standalone/BUILD.bazel), [consumer code](examples/standalone/src/lib.rt) and [proof configuration](examples/standalone/proofs/Lib.antt) form a minimal example. Copy them into an empty project alongside the module file above.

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
bash math/tests/negative.sh
bash examples/cursor/negative.sh
bash binary/tests/negative.sh
bash linear/tests/negative.sh
bash examples/stream/negative.sh
bash examples/standalone/check.sh
bash examples/standalone/negative.sh
```

The full check builds all six targets and runs the ASCII, math, binary, vector and streaming test programs. Negative controls exercise a missing reciprocal, cursor boundary errors, a stale cursor, a partially consumed word, an incorrect retry position, a reversed determinant and swapped byte order. They require the expected proof diagnostic. A toolchain failure cannot substitute for that evidence.

To reproduce the source release with Python 3.11+, run `python3 ci/package.py /path/to/new-directory`. The packer refuses existing destinations. `python3 ci/check_archive.py` uses Linux and Bazel to build a fresh consumer from the packaged ZIP, check all six dependency closures, reject the wrong wire order and repeat a locked build through a scratch Bazel registry. Successful [verification runs](https://github.com/rattle-stack/core/actions/workflows/verify.yml) retain both archives, the catalog and their checksums as the **rattlestack-core-source** artifact.

For incremental checks of the libraries and example targets, run `bash verify.sh --trial`. Set `RATTLE_JOBS=1` to reduce the number of concurrent Bazel actions. The proof checker can still use multiple threads and requires substantial RAM.

For fast feedback on one crate, run:

```sh
bazel run --override_module="rattle=$RATTLE_HOME/rattle" //bytes:stack_bytes.dev
```

An incremental trial checks local goals. Complete builds also check dependencies. See [Rattle's trust model](https://github.com/anthropics/rattle#security-considerations). Use the preview only for reviewed research code.

## License

RattleStack Core is available under the [Apache License 2.0](LICENSE).
See [NOTICE](NOTICE) for attribution. The compiler and container image are separate dependencies.
