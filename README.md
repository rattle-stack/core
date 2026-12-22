<a href="https://github.com/rattle-stack"><img src=".github/brand/rattlestack.png" width="88" height="88" alt="RattleStack"></a>

# RattleStack Core

Independent [Rattle](https://github.com/anthropics/rattle) libraries for numeric code and binary protocols. Each target has its own contracts and proof configuration.

| Bazel target | Rattle crate | Purpose |
| --- | --- | --- |
| `//math:stack_math` | [stack_math](math/) | IEEE reciprocal square roots for f32 and f64, plus a two-step binary32 approximation |
| `//bytes:stack_bytes` | [stack_bytes](bytes/src/lib.rt) | Read and write 16-bit unsigned words in wire order |
| `//spans:stack_spans` | [stack_spans](spans/src/lib.rt) | Clip ranges, consume complete frames and split bounded byte spans |

All three libraries are independent. [The frame example](examples/frame/src/lib.rt) combines bytes and spans. [The round-trip example](examples/roundtrip/src/lib.rt) uses only bytes. [The cursor example](examples/cursor/src/lib.rt) reads one big-endian word at a bounded cursor and leaves the cursor unchanged on a short read, including next to `u32::MAX`. It models cursor accounting only and does not read a buffer. Its [wrong-boundary twin](examples/cursor/wrong/src/lib.rt) must fail verification.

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

To avoid a neighboring checkout, put this in your application's `MODULE.bazel`. This example pins the library sources to [f861c21](https://github.com/rattle-stack/core/commit/f861c21765cb0bb075af0cecc78931a61abccccd). If you change the revision, review the code and update the digest and archive prefix together.

```python
module(name = "consumer")

bazel_dep(name = "rattle")
bazel_dep(name = "rattlestack_core")
archive_override(
    module_name = "rattlestack_core",
    urls = ["https://github.com/rattle-stack/core/archive/f861c21765cb0bb075af0cecc78931a61abccccd.tar.gz"],
    sha256 = "b5128f5e973c76538dfe88544f1ec8817ec5ba22996d210566c68a9fa0779181",
    strip_prefix = "core-f861c21765cb0bb075af0cecc78931a61abccccd",
)
```

Use `@rattlestack_core//math:stack_math` for just the math functions, or the byte-order label from the local example. Bazel fetches the full source archive. Selecting `@rattlestack_core//bytes:stack_bytes` builds the bytes crate and its prerequisites. The spans and math crates stay outside that dependency graph.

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
bash examples/standalone/check.sh
bash examples/standalone/negative.sh
```

The first command includes a compiled test of the three reciprocal square root functions. The second checks that dropping the reciprocal fails its named proof obligation. The last command checks a deliberately incorrect consumer. It reads a big-endian field as little-endian. The check requires the open `returns-clause-wire` goal for `wrong_order`. A setup error or a silent pass fails this control.

For incremental checks of the libraries and example targets, run `bash verify.sh --trial`. Set `RATTLE_JOBS=1` to reduce the number of concurrent Bazel actions. The proof checker can still use multiple threads and requires substantial RAM.

For fast feedback on one crate, run:

```sh
bazel run --override_module="rattle=$RATTLE_HOME/rattle" //bytes:stack_bytes.dev
```

An incremental trial checks local goals. Complete builds also check dependencies. See [Rattle's trust model](https://github.com/anthropics/rattle#security-considerations). Use the preview only for reviewed research code.

## License

RattleStack Core is available under the [Apache License 2.0](LICENSE).
See [NOTICE](NOTICE) for attribution. The compiler and container image are separate dependencies.
