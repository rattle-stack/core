# Merkle tree proofs

`//merkle:stack_merkle` checks that an entry is in an append-only log,
and that an older state of the log is the start of a newer one. The tree
is that of RFC 9162 section 2.1, which is also that of RFC 6962.
Certificate Transparency, Sigstore's Rekor and Go's checksum database
use it. The [library](src/lib.rt) uses [`sha256`](../sha256/README.md)
and [`tagcmp`](../tagcmp) and allocates no storage.

**What the proofs do not cover.** They cover the output, not timing or
other side channels. This library is not audited. Do not protect real
secrets with it. Nothing here is secret in normal use, so the code
branches on sizes and stops at the first error.

**What the caller still has to do.** The root and the size have to come
from a source you trust, such as a tree head whose signature you
checked. This library checks no signatures and parses no formats.

## An entry in a log

```rust
use stack_merkle::{leaf_hash, verify_inclusion};

let leaf = leaf_hash(entry);
if verify_inclusion(&leaf, index, size, path, &root) {
    // `entry` is entry number `index` of the log with this size and root.
}
```

Entries are numbered from 0. `path` is the hashes of the proof, 32 bytes
each, one after the other, in the order in which the RFC lists them. An
index that is not below the size gives false. So does a path that is too
short, too long or not a whole number of hashes.

If your format stores the hashes one by one, check that each has 32
bytes before you join them. Joined hashes have no borders: an empty one
disappears, and this library cannot see that it was there.

`node_hash(&left, &right)` is the hash of an inner node.

## Two states of a log

```rust
use stack_merkle::verify_consistency;

if verify_consistency(first, second, path, &first_root, &second_root) {
    // The log with `second` entries starts with the `first` entries of the old one.
}
```

The RFC defines these proofs for `0 < first < second`, and every other
pair of sizes gives false. For two trees of the same size, compare the
roots.

## What the contracts promise

The [definitions](specs/Defs.antt) are written to be read next to the
RFC, with its section numbers. `MTH`, `PATH` and `PROOF` are the RFC's,
with the hashes of a path concatenated. [Claims](specs/Claims.antt) says
what an accepted proof shows.

| Function | Contract |
| --- | --- |
| `leaf_hash(data)` | The result is SHA-256 of the byte 0 and `data` |
| `node_hash(left, right)` | The result is SHA-256 of the byte 1, `left` and `right` |
| `verify_inclusion(leaf, index, size, path, root)` | True exactly if `root_from_path leaf index size path` is `root` |
| `verify_consistency(first, second, path, first_root, second_root)` | True exactly if `roots_from_path` gives both roots |

All four end and never panic, for every input. The last two have two more
clauses each, which say what the answer means.

**Good proofs are accepted.** For every list of entries `D` with `size`
entries and root `MTH D`, the path `PATH index D` is accepted for the
leaf hash of `D[index]`. The proof `PROOF first D` is accepted for the
first `first` entries of `D` and the whole of `D`.

**Accepted proofs mean something.** Let `D` be any list of `size`
entries whose root is `root`.

- If `verify_inclusion` says true, then `leaf` is the leaf hash of
  `D[index]`, or two different byte strings with the same SHA-256 exist.
- If `verify_consistency` says true, and `A` is any list of `first`
  entries with the root `first_root`, then `A` is the first `first`
  entries of `D`, or two such strings exist.

The second case is `specs.Collision`: both strings, a proof that they
differ and a proof that their hashes are equal. The proof constructs the
two strings from the entries and the path. So nothing here assumes that
SHA-256 has no collisions, and nothing proves that they are hard to
find. That is an assumption about SHA-256 which the reader makes.

Things to know when you read these clauses:

- They are about a list `D` with exactly `size` entries. A proof for one
  size can also pass for another: the proof for entry 0 of 3 passes as
  one for entry 0 of 4, with the same root. Take the size and the root
  from the same tree head.
- They do not say that such a `D` exists, or that the log shows the same
  tree to everybody.
- RFC 9162 writes the check as numbered steps. `climb` and `follow` in
  the definitions go up one level at a time instead. That both forms
  agree is tested by the script below on many inputs, and not proved.
  The two statements above do not depend on it, since they are about
  `MTH`, `PATH` and `PROOF`.
- Sizes are below 2^64. The standard defines SHA-256 for inputs of fewer
  than 2^61 bytes, and a leaf hash adds one byte to the entry. The
  contracts hold for longer entries with the definition that
  [`sha256`](../sha256/README.md) gives for them.

## For a proof that uses this library

These are in `Rattle.stack_merkle.specs.Lemmas`.

| Module | Lemmas |
| --- | --- |
| `Inclusion` | `inclusion-complete`, `inclusion-sound`, and `inclusion-sound_entry`, which is about an entry instead of its leaf hash |
| `Consistency` | `consistency-complete`, `consistency-sound`, and `MTH-injective`: two lists of the same length with the same root are equal, or there is a collision |
| `Trees` | The RFC's equations for `MTH` and `PATH`, such as `MTH-split`, and `length-MTH` |
| `Vectors` | The root, a path and a consistency proof for three entries, computed by the checker |

The [tests](tests/src/main.rt) have an example, `holds_entry`. Its
contract says that the entry itself is in the list, and its
[proof](tests/proofs/Lib.antt) is a few lines.

## Check the examples

From the Core root, run `python3 -B merkle/tests/reference.py`. It builds
the trees of the certificate-transparency project's eight reference
entries with Python's `hashlib` and compares their roots with the
published ones. It checks the [generated cases](tests/src/cases.rt):
every index in every size from 1 to 8, every pair of sizes, and damaged
proofs. It also compares the level-by-level check with the RFC's
numbered steps for trees of up to 40 entries. This step needs no Rattle
compiler.

The library also gave the expected answer on 143 of the 196 inclusion and
consistency cases that
[transparency-dev/merkle](https://github.com/transparency-dev/merkle/tree/dd85359d53b14716b8ff1b56ffb007a764ae3632/testdata)
publishes, in a build without proofs. The other 53 have a root or a hash
that is not 32 bytes long, which these functions cannot be given. One of
the 143 compares a tree with itself. Theirs accepts it, and this library
refuses it, as said above.

On a [Linux proof host](../README.md#build-and-check), run the actual
consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //merkle/tests:merkle_vectors
bash merkle/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number
of the first that fails. The negative control is an inclusion check that
ignores bytes after the last whole hash, which the prover has to refuse.
