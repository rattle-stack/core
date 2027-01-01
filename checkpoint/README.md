# stack_checkpoint

Checks an entry of a transparency log end to end. It reads a [signed note](https://c2sp.org/signed-note),
checks its Ed25519 signature, reads the [checkpoint](https://c2sp.org/tlog-checkpoint) in it, and follows an
inclusion proof from the entry to the checkpoint's root. Go's checksum database sum.golang.org uses these
formats, and so do other logs. Each public function is proved against a [definition](specs/Defs.antt) written
from those two pages, for every input. Nothing allocates and nothing can panic. Ed25519 comes from
[`stack_ed25519`](../ed25519) and the tree from [`stack_merkle`](../merkle).

**Read this before use.**

- **It does not detect a log that shows different trees to different people.** True means that the entry is in
  the tree of this one checkpoint. To find out whether others see the same tree, compare checkpoints with them,
  or ask for the signatures of witnesses, which this library ignores.
- **It does not compare two checkpoints.** That a log only grew is for `verify_consistency` in
  [`stack_merkle`](../merkle).
- **"Signed" means that the written definition of Ed25519 verification holds** for the key, the text and the
  signature. No theorem here says that signatures are hard to forge. Nothing proves that the Ed25519 formulas
  are the group law of the curve.
- **A second case is part of the contract.** Either the entry is in the log at this place, or two different
  strings with the same SHA-256 exist. That nobody can find two such strings is an assumption.
- **Nothing shows whose key it is, or that an entry is true.** Get the key from a place you trust.
- **Only Ed25519 keys of type `0x01` are read.** Go's own command now also demands an ML-DSA-44 signature on
  the checkpoints of sum.golang.org. This library ignores that line, so it asks for less than Go does.
- **The proofs cover the output and not the timing.** Nothing here is secret, and the time depends on all of it.
- **The library is not audited.**

## Use

```rattle
use stack_checkpoint::{parse_key, verify_entry};

let key_text = b"sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8";
let Some(key) = parse_key(key_text) else { return false; };
// The path is the hashes of the proof, 32 bytes each, one after the other, the one nearest to the entry first.
verify_entry(&key, b"go.sum database tree", note, record, index, path)
```

The origin is the whole first line of the checkpoint. The pages recommend the same text for it and for the key
name, but sum.golang.org has two different ones, as above. Always give the origin that you expect: one key may
sign for several logs.

| Function | Contract |
|---|---|
| `parse_key(text: &[u8]) -> Option<Key<'_>>` | `Some(key)` only if `specs.IsKey text key`. `None` only if that holds for no key |
| `open_note(key, note: &[u8]) -> Option<&[u8]>` | `Some(text)` only if `specs.Opens key note text`. `None` only if that holds for no text |
| `parse_checkpoint(text: &[u8]) -> Option<Checkpoint<'_>>` | `Some(it)` only if `specs.IsCheckpoint text it`. `None` only if that holds for no checkpoint. Checks no signature |
| `open_checkpoint(key, origin: &[u8], note) -> Option<Checkpoint<'_>>` | `Some(it)` only if `specs.SignedCheckpoint key origin note it`. `None` only if that holds for no checkpoint |
| `verify_entry(key, origin, note, entry: &[u8], index: u64, path: &[u8]) -> bool` | The four clauses below |

None of them has a `requires`. The clause `sound` of `verify_entry` says what true means:

```text
result ≡ true → (it : types.Checkpoint)
    × specs.SignedCheckpoint key.now origin.now note.now it × specs.EntryOf it index entry.now
```

There is a checkpoint `it` with two properties. The note is well formed and signed by the key, and its text is
`it`, with this origin. And every list of entries `D` that has the size and the root of `it` has `entry` at
`index`, counted from 0, or two different strings with the same SHA-256 exist.

The other three clauses say when the answer is true:

- `accepted` and `complete`: exactly if the note is a signed checkpoint of this origin and
  `root_from_path`, the climb of RFC 6962 in `stack_merkle`, leads from the entry to its root.
- `paths`: always, if the checkpoint has the size and the root of a list `D`, the entry is number `index` of
  `D`, and `path` is RFC 6962's `PATH` for it. So an honest proof is never refused.

## What is accepted

The pages leave some things open, and Go's package `golang.org/x/mod/sumdb/note` differs in a few. This
library decides them as follows.

| Input | Decision |
|---|---|
| A key with another signature type than `0x01` | Refused |
| A key id that is not the SHA-256 value of the name and the key | Refused |
| Capital letters in the key id | Refused. The page says lowercase. Go takes both |
| Base64 without padding, or with an unused bit set | Refused. Each value has one text |
| A key name that is empty or has a plus or a Unicode space | Refused, in a key and in any signature line |
| A note that is not UTF-8, or has a control character other than the newline | Refused |
| Empty lines in the text | Allowed in a note. The last empty line starts the signatures |
| Signature lines of other keys | Ignored, whatever their signature is, but they have to be well formed |
| One wrong signature line of this key | The whole note is refused, also if another line of this key is right |
| Two lines of this key, both right | Accepted. The checkpoint page forbids a log to write that |
| A signature line with no byte after the key id | Refused, as in Go |
| The number of signature lines | No limit. The page recommends one, and Go stops at 100. Limit the size of a note before you call |
| The size in a checkpoint | Digits without leading zeros, below 2^64. Go stops at 2^63 - 1 |
| Extension lines | Kept in `extensions` and not interpreted. An empty one is refused |
| Any origin that is not empty | Allowed by `parse_checkpoint` |

**Odd keys and signatures.** The Ed25519 check uses the RFC's equation with the factor 8. For what an honest
signer makes, that changes nothing. Go's `sumdb/note` checks with Go's `crypto/ed25519`, which has no factor. For
odd inputs:

- A public key of small order is accepted here and in Go. Anyone can sign for such a key. A log's key
  comes from your own list. If yours can come from a stranger, ask `has_small_order` of the
  [Ed25519 library](../ed25519/README.md) first.
- If a point of small order is a part of the public key or of a signature, this library can accept what Go refuses.
- Go also accepts a public key whose y-coordinate is 2^255 - 19 or more, or that has x = 0 with the sign bit set. Here
  no signature is right for it.

## For a proof that uses this library

In `Rattle.stack_checkpoint.specs.Lemmas`:

- `Names.key_unique`, `Notes.opens_unique`, `Names.checkpoint_unique` and `Notes.signed_unique`: a text stands
  for at most one key, a note opens to at most one text, and so on.
- `Examples` shows that `IsKey` holds for the key of sum.golang.org and for the one in the signed-note page,
  and `IsCheckpoint` for a real checkpoint. The checker computes them, with the SHA-256 of the key ids. It does
  not compute the Ed25519 equation or the tree for them.

## Check the examples

From the Core root, run `python3 -B checkpoint/tests/reference.py`. It needs no Rattle compiler and no network.
It checks the [generated cases](tests/src/cases.rt) and `lemmas/Examples.antt` against a model in Python, which
uses the models of [`ed25519/tests`](../ed25519/tests/reference.py) and
[`merkle/tests`](../merkle/tests/reference.py). It also compares the definition's byte test for key names with
the list of Unicode spaces, for every character. The inputs are:

- A checkpoint of sum.golang.org, the record of `rsc.io/quote v1.5.2` and its inclusion proof of 27 hashes, in
  [`gosumdb.json`](tests/vectors/gosumdb.json) with their source and date. [`fetch.py`](tests/fetch.py) made that
  file from the lookup page and the public tiles. Running it again writes a newer checkpoint, so then the
  generated files have to be made again too. The key is from Go's source,
  `src/cmd/go/internal/modfetch/key.go`.
- The example key and note of the signed-note page.
- Keys, notes and small logs made with two test keys. Their seeds are in `reference.py`, so never use them for
  anything else.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //checkpoint/tests:checkpoint_vectors
bash checkpoint/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number of the first that fails. The negative
control is a reader that never looks at the origin. The prover has to refuse it, at the clause `origin` and
nowhere else.
