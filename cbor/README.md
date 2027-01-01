# stack_cbor

A strict reader and a small writer for CBOR, as [RFC 8949](https://www.rfc-editor.org/rfc/rfc8949) defines it.
The reader takes only the core deterministic encoding of section 4.2.1, with [one exception](#decisions): it does not
look into bignums. It works on the bytes that you have and
copies none of them. Each public function is proved against [definitions](specs/Defs.antt) that name the RFC's
sections, for every input. Nothing allocates and nothing can panic.

**Read this before use.**

- **Only deterministic items.** Valid CBOR in another form is refused: a longer head than needed, an indefinite
  length, map keys out of order, or a floating-point number that fits in a shorter format.
- **At most 128 levels.** More than 128 arrays, maps and tags inside one another are refused, also if the innermost one
  is empty. The limit is in the contracts. The code has no recursion.
- **Floating-point keys** of a map are compared by their bytes. See [below](#decisions).
- **Tags have no meaning here.** The reader gives the number of a tag and its item. It does not check that a date
  is a date, or that a bignum could be an integer.
- **The writer does not check the whole item.** It writes one head or one string at a time. You have to write as
  many items as the head says, and the keys of a map in order. `valid` tells whether the result is right.
- **The proofs cover the output, not timing or other side channels.** The time depends on the bytes. Do not use
  the lookups to compare secrets.
- **The library is not audited.** Do not protect real secrets with it.

## Use

```rattle
use stack_cbor::{parse, write_bytes, write_int, write_map};

/// Write {1: 2, -2: x}.
fn write_key(out: &mut [u8], x: &[u8]) -> Option<usize> {
    let at = write_map(out, 0, 2)?;
    let at = write_int(out, at, 1)?;
    let at = write_int(out, at, 2)?;
    let at = write_int(out, at, -2)?;
    write_bytes(out, at, x)
}

/// The x of such a key.
fn read_key(text: &[u8]) -> Option<&[u8]> {
    let key = parse(text)?;
    let 2 = key.get_int(1)?.as_i64()? else { return None; };
    key.get_int(-2)?.as_bytes()
}
```

### Read

| Function | Contract |
|---|---|
| `parse(text: &[u8]) -> Option<Value>` | `Some` exactly if the whole text is one item (`specs.Item 128`). The value has that text |
| `valid(text) -> bool` | True exactly if `parse` gives a value |
| `parse_front(text) -> Option<(Value, &[u8])>` | The item at the front and the bytes after it. `None` only if no item stands at the front |
| `less(one: &[u8], other: &[u8]) -> bool` | The bytewise order that map keys have to rise in (`specs.less`) |
| `Value::encoded() -> &[u8]` | The bytes of the item |
| `Value::kind() -> Kind` | The kind is right (`specs.IsKind`). `Lemmas.Building.kind-same` proves that an item has only one |
| `Value::as_u64() -> Option<u64>` | `Some(n)` only for the unsigned integer `n`. `None` only if it is no unsigned integer |
| `Value::as_negative() -> Option<u64>` | The same for the negative integer -1 - n |
| `Value::as_i64() -> Option<i64>` | The same for an integer of either sign. `None` also below -2^63 and from 2^63 on |
| `Value::as_bytes() -> Option<&[u8]>` | The same for the content of a byte string |
| `Value::as_text() -> Option<&str>` | The same for the content of a text string |
| `Value::as_simple() -> Option<u8>` | The same for the number of a simple value, 20 to 23 included |
| `Value::as_bool() -> Option<bool>`, `Value::is_null() -> bool` | The same for false, true and null |
| `Value::as_float() -> Option<FloatBits>` | The bits of a floating-point number as `Half(u16)`, `Single(u32)` or `Double(u64)`. `None` only if it is none |
| `Value::tag() -> Option<(u64, Value)>` | The number of a tag and the item in it. `None` only if it is no tag |
| `Value::elements() -> Option<Elements>` | `Some` exactly for an array. All its items are still to come (`specs.ElementsLeft`) |
| `Elements::next() -> Option<Value>` | The first of the items to come, and then the others are left. `None` only at the end |
| `Value::members() -> Option<Members>`, `Members::next() -> Option<(Value, Value)>` | The same for the pairs of a map (`specs.MembersLeft`) |
| `Value::get(key: &[u8]) -> Option<Value>` | The value for a key that you give as an encoded item (`specs.Has`). `None` only if the item is no map or the map does not have the key |
| `Value::get_text(key: &str)`, `Value::get_int(key: i64)` | The same for a text string or an integer as the key |

The fields of `Value`, `Elements` and `Members` are private, and each carries a proof that its text is what the
type says. So what you hold always comes from a valid item, and there is no error to handle while you step
through it.

### Write

`write_unsigned(out, at, n)`, `write_negative(out, at, n)` for -1 - n, `write_int(out, at, number)`,
`write_bytes(out, at, content)`, `write_text(out, at, content)`, `write_array(out, at, count)`,
`write_map(out, at, count)`, `write_tag(out, at, number)`, `write_bool(out, at, it)` and `write_null(out, at)`.

They all have the same contract. `Some(end)` says that the bytes from `at` to `end` are now this head or item, and
that no other byte of the buffer changed (`specs.Written`). `None` says that it does not fit, and that the buffer
is as it was (`specs.NoRoom`). None of them has a `requires`, so `at` may also be after the end.

There is no writer for floating-point numbers, for undefined or for other simple values.

## One value, one encoding

`Lemmas.Encoding.one-encoding` proves that two items that stand for the same value are the same bytes.
`Same` in that file says what the same value is: the same number, string, simple value or tag, arrays with the same
values in order, and maps where each has the pairs of the other, in any order. A floating-point number counts as the
same only with the same bits in the same format. That a half, a single and a double with one numeric value cannot
all be valid is the rule `fits_half` and `fits_single` in the definitions. No lemma relates that rule to the real
number that the bits stand for. [`tests/reference.py`](tests/reference.py) compares it with two other ways to find
the shortest format.

The other direction, that one item has only one value, is in `unsigned-same`, `negative-same`, `bytes-same`,
`text-same`, `array-same`, `map-same`, `tag-same` and `Building.integer-same`. So what the writer writes is read back
as the same value. `Building` also has a lemma for each kind that says that the text is an item, such as `array-item`
and `map-item`. With them a program can prove that what it put together is valid.
`Order.has-one` proves that a map has only one value for a key, and `Examples` has the definitions on a few texts.

## Decisions

| Input | Decision |
|---|---|
| Bytes after the item | `parse` refuses them. `parse_front` gives them back |
| The same key twice in a map | Refused, because the keys have to rise |
| The older order of section 4.2.3, with shorter keys first | Refused where it differs. For a map with only text keys, only byte string keys, only unsigned or only negative keys, both orders are the same |
| A text string that is not UTF-8 | Refused, at any level. There is no Unicode normalization |
| Simple values 0 to 19 and 32 to 255 | Accepted, as `Kind::Simple`. 24 to 31 are refused, as in section 3.3 |
| Floating-point numbers | Accepted in the shortest format that keeps the value. The library gives the bits and does no arithmetic |
| NaN | Goes by its bits. It is refused if the bits that a shorter format would drop are all zero. All other NaNs are accepted, so there are many. Section 4.2.2 lets a protocol allow only `f97e00` |
| `1` and `1.0` as keys of one map | Accepted. Section 5.6.1 says that they are different |
| `0.0` and `-0.0` as keys of one map, or two NaNs that differ only in the sign | Accepted, because their bytes differ. Section 5.6.1 calls such keys equal, so if your maps have floating-point keys you have to check this yourself |
| A bignum (tag 2 or 3) that would fit in an integer, or that starts with a zero byte | Accepted as a tag, because tags have no meaning here. Section 3.4.3 prefers the integer and no leading zeros, so section 4.2.1 rules these out. If you read bignums, check this yourself |
| Integers from 2^63 on, and below -2^63 | Valid. `as_i64` gives `None`. `as_u64` and `as_negative` give the argument |
| Reserved heads 28 to 30, and the break code | Refused |

## What it costs

`parse` keeps 128 frames of 48 bytes on the stack on a 64-bit machine, about 6 KB. It goes through the text once,
and compares each key with the one before it. The library keeps no index. `Elements::next` and `Members::next` go
through the item that they return again, and the lookups go through the map up to the key. So a program that walks
through a whole item reads its innermost part once for each level around it, which is up to 128 times. For 1 MB of
hostile input on one machine, `parse` took at most 9 ms, one step at most 4 ms, and a walk through everything 0.26 s.

## For WebAuthn

`stack_enroll` and `stack_passkey` read their fixed forms by hand and do not use this library. What they read fits
it: an attestation object is a map with the text keys `fmt`, `attStmt` and `authData`, for `get_text`. A COSE key is
a map with the integer keys 1, 3, -1, -2 and -3, for `get_int`. It stands inside the authenticator data with
possible extensions after it, for `parse_front`.

## Check the examples

From the Core root, run `python3 -B cbor/tests/reference.py`. It needs no Rattle compiler. It has two models that
share nothing: a strict reader, and a loose reader with an encoder. A text has to be accepted exactly if the encoder
gives the same bytes again. They agree on more than 719,000 texts, and the [generated cases](tests/src/cases.rt) are
checked against them. The cases have all examples of appendix A, of which 64 are deterministic and 17 are not, and all
malformed examples of appendix F.1. [VECTORS.txt](tests/VECTORS.txt) says where they come from.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //cbor/tests:cbor_vectors
bash cbor/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number of the first group that fails. The negative
control reads a negative integer as -n and not as -1 - n. The prover has to refuse it, at the clause `found` and
nowhere else.
