# stack_json

A strict reader for JSON, as [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259) defines it. It works on the
bytes that you have, and copies nothing except a string that you ask for. Each public function is proved
against a [grammar](specs/Defs.antt) that quotes the RFC's rules, for every input. Nothing allocates and
nothing can panic.

**Read this before use.**

- **At most 128 levels.** A text in which more than 128 arrays and objects stand around one place is
  refused, also if the RFC allows it. The limit is in the contracts. It bounds the recursion.
- **Fractions and exponents are not turned into numbers.** `1.5` and `1e3` are valid, and you can get their
  text. Only whole numbers are read.
- **Half of a surrogate pair**, such as `"\ud800"`, is a valid string by the RFC's grammar, so the text is
  accepted. But it stands for no character, so `read` refuses it. See [below](#decisions).
- **The proofs cover the output, not timing or other side channels.** The time depends on the text, and the
  time of `get` and `is` on the name too. Do not use them to compare secrets.
- **The library is not audited.** Do not protect real secrets with it.

## Use

```rattle
use stack_json::{Lookup, parse};

/// The port in {"server": {"port": 8080}}.
fn port(config: &[u8]) -> Option<u64> {
    let value = parse(config)?;
    let Lookup::One(server) = value.get(b"server") else { return None; };
    let Lookup::One(port) = server.get(b"port") else { return None; };
    port.as_u64()
}
```

| Function | Example | Contract |
|---|---|---|
| `valid(text: &[u8]) -> bool` | `valid(b"[1,]")` is false | True exactly if `specs.JsonText 128 text` |
| `parse(text) -> Option<Value>` | `parse(b" [1] ")` has the text `[1]` | `Some(value)` only if `value` is the text's value (`specs.JsonOf`). `None` only if `specs.JsonText 128 text` is false |
| `Value::text()` | | The bytes of the value, without white space at the two ends |
| `Value::kind() -> Kind` | `Kind::Array` | The kind is right (`specs.IsKind`). `Lemmas.Cursor.kind-same` proves that a text has only one |
| `Value::elements() -> Option<Elements>` | | `Some` exactly for an array. All its elements are still to come (`specs.ElementsLeft`) |
| `Elements::next() -> Option<Value>` | `1`, then `None` | The first of the elements to come, and then the others are left. `None` only if there is none |
| `Value::members() -> Option<Members>` | | The same for an object |
| `Members::next() -> Option<(JsonString, Value)>` | `"a"` and `1` | The same for members, as the name and the value |
| `Value::get(name: &[u8]) -> Lookup` | `One`, `Missing`, `Repeated` or `NotObject` | Which values have this name (`specs.Picks`): one, none, or two or more |
| `Value::string() -> Option<JsonString>` | | `Some` exactly for a string, with the same text |
| `JsonString::text()` | `"\u20ac"`, with its quotation marks | The bytes of the string as written |
| `JsonString::read(out: &mut [u8]) -> Option<usize>` | `€`, 3 bytes | `Some(n)` only if the string says the first `n` bytes of `out` (`specs.Says`), and the bytes after those are unchanged. `None` only if it says nothing, or more than fits. Then `out` may be partly written |
| `JsonString::is(name: &[u8]) -> bool` | `"\u0061"` is `a` | True exactly if the string says these bytes |
| `Value::as_u64() -> Option<u64>` | `8080` | `Some(n)` only if the text is a whole number without a sign and `n` is its value (`specs.IsNatural`). `None` only if it is no such number, or 2^64 or more |
| `Value::as_i64() -> Option<i64>` | `-5` | The same with an optional minus (`specs.IsInteger`), from -2^63 to 2^63 - 1 |

None of them has a `requires`. The fields of `Value`, `Elements`, `Members` and `JsonString` are private,
and each carries a proof that its text is what the type says. So what you hold always comes from a valid
text, and there is no error to handle while you step through it. A program may still have several of them
from different texts, and no contract says which text a value came from unless you keep that fact yourself.

## Decisions

| Input | Decision |
|---|---|
| A name that occurs twice in an object | The text is valid, since the RFC only says that names SHOULD be unique. `get` gives `Repeated` and no value. `members` shows both |
| How names are compared | After their escapes are resolved, byte by byte. So `"a"` and `"\u0061"` are the same name. There is no Unicode normalization |
| `"\ud800"`, and a pair in the wrong order | Valid. `read` gives `None`, and `is` gives false for every name. So `get` never finds a member with such a name, and does not count it as a repeated one |
| A surrogate code point as bytes, `ED A0 80` | Refused. It is not UTF-8 by RFC 3629 |
| Overlong UTF-8, or code points above U+10FFFF | Refused |
| A byte order mark at the start | Refused. The RFC allows a parser to ignore it, and its grammar does not have it |
| UTF-16 and UTF-32 | Refused |
| `NaN`, `Infinity`, comments, single quotes, a comma after the last item | Refused |
| An empty text, or one with white space alone | Refused |
| `"\u0000"` | Valid. `read` writes a zero byte |
| `-0` | `as_i64` gives 0. `as_u64` gives `None`, because of the sign |
| `1.0` and `1e3` | `None` from both, though they are whole |
| A number with many digits | Valid at any length |

## What it costs

`parse` goes through the text once. The library keeps no index. `Elements::next` and `Members::next` go
through the item that they return again, and `get` goes through the whole object. So if you visit every value
of a text, each byte is read about once more for each level around it.

The recursion goes at most 128 levels deep, with three calls for each level. The stack that this takes is
not part of a contract.

## The grammar

The RFC lets white space stand on both sides of `[ ] { } : ,`. Read letter for letter, that gives one text
several parses, because the same white space can belong to a value or to the character next to it. The
definitions in `specs/Defs.antt` give each piece of white space one place, so that "the elements of this
array" means one list of texts. [`specs/Rfc.antt`](specs/Rfc.antt) has the RFC's own rules, and two lemmas
prove that both accept the same texts.

For a proof that uses this library, `Rattle.stack_json.specs.Lemmas` has, among others:

- `Rfc.from-rfc` and `Rfc.to-rfc`: the two forms of the grammar have the same texts.
- `Cursor.group-same`: an array or object has only one list of items.
- `Cursor.member-same`: a member has only one name and one value.
- `Cursor.picks-same`: one name picks only one list of values in an object.
- `Cursor.kind-same`: a value has only one kind.
- `Sayings.says_same`: a string says only one list of bytes.
- `Examples`: the definitions on a few texts that you can read there.

## Check the examples

From the Core root, run `python3 -B json/tests/reference.py`. It needs no Rattle compiler. It has its own
model of the library and checks the [generated cases](tests/src/cases.rt) against it. It also compares the
model with two other sources.

**JSONTestSuite.** The [test_parsing](https://github.com/nst/JSONTestSuite) files by Nicolas Seriot, at commit
`1ef36fa01286573e846ac449e8683f8833c5b26a`, under the [MIT licence](tests/vectors/jsontestsuite-LICENSE).
316 of the 318 files are in `tests/vectors/jsontestsuite.json`, and the compiled tests run them. The model
makes the two large ones, of 100,000 and 250,001 bytes, itself. All 95 `y_` files are accepted and all 188
`n_` files are refused. The suite leaves the 35 `i_` files open:

| `i_` files | Answer |
|---|---|
| 10 with very large or very small numbers | Accepted |
| 10 with half of a surrogate pair in an escape | Accepted |
| 10 with bytes that are not UTF-8 | Refused |
| 3 in UTF-16, and 1 with a byte order mark | Refused |
| 1 with 500 nested arrays | Refused, because of the limit |

`reference.py --report` prints the answer for each file.

**Python's `json` module**, on those files and on about 171,000 generated texts. Both give the same answer and
the same values, except that `json.loads` also takes:

- `NaN`, `Infinity` and `-Infinity`,
- bytes in UTF-16 or UTF-32, and a byte order mark before UTF-8,
- surrogate code points written as bytes in UTF-8 form,
- more than 128 levels.

Python also keeps the last of two members with the same name, where `get` gives `Repeated`. And it gives a
string with half of a surrogate pair, where `read` gives `None`.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //json/tests:json_vectors
bash json/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number of the first group or case that
fails. The negative control is a lookup that takes the first member with the name and does not look for a
second. The prover has to refuse it, at the clause `only` and nowhere else.
