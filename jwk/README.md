# stack_jwk

Finds an Ed25519 public key in a JSON Web Key Set, the document that a login server publishes at its `jwks_uri`
([RFC 7517](https://www.rfc-editor.org/rfc/rfc7517), with the key type OKP of
[RFC 8037](https://www.rfc-editor.org/rfc/rfc8037)). It stands between `key_id` and `verify_ed25519` of
[`stack_jwt`](../jwt).

Each public function is proved against a [definition](specs/Defs.antt), for every input. Nothing allocates and
nothing can panic. JSON comes from [`stack_json`](../json), base64url from [`stack_jws`](../jws), and SHA-256
from [`stack_sha256`](../sha256).

**Read this before use.**

- **The library is not audited. Do not protect real secrets with it.**
- **It fetches nothing. A key set is only as trustworthy as the connection that it came over.** Get it over HTTPS,
  from an address in your own configuration and never from one that a token names.
- **The proofs cover the output, not timing or other side channels.** All that is read here is public.
- Keys of other types (RSA, EC, X25519, Ed448), private keys and encrypted key sets are not here.

## Use

```rattle
use stack_jwk::find_ed25519;
use stack_jwt::{key_id, verify_ed25519};

let Some(size) = key_id(token, &mut name) else { return None; };
let Ok(key) = find_ed25519(set, name.split_at(size).0) else { return None; };
let Ok(claims) = verify_ed25519(&key, token, &policy, now, &mut out) else { return None; };
```

`check` in the [tests](tests/src/main.rt) is this program. Its contract, proved from those of the three functions,
says that an accepted token was signed with the one key that the set has for the token's key id.

To read a document that is one key, and to compute its thumbprint:

```rattle
use stack_jwk::{read_ed25519, thumbprint};

let Ok(key) = read_ed25519(document) else { return None; };
let print: [u8; 32] = thumbprint(&key);
```

| Function | Contract |
|---|---|
| `find_ed25519(set, kid) -> Result<[u8; 32], Refusal>` | `Ok(key)` exactly if `specs.KeyFor set kid key` holds. `Err(why)` only if `specs.BecauseFind why` holds |
| `read_ed25519(document) -> Result<[u8; 32], Refusal>` | `Ok(key)` exactly if `specs.ReadsKey document key` holds. `Err(why)` only if `specs.BecauseRead why` holds. A `kid` has no effect |
| `thumbprint(public_key) -> [u8; 32]` | The SHA-256 thumbprint of [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638). Some servers use its base64url text as the key id |

None of them has a `requires`.

## Which key is found

The set is a JSON object with one `keys`, which is an array. An element of it is a candidate if it is an object
whose `kid` is the key id, whose `kty` is `OKP` and whose `crv` is `Ed25519`, each there once. **There has to be
one candidate and no other, and it has to be usable:**

- **`d`** is absent. RFC 8037 section 2 forbids it in a public key.
- **`use`** is `sig`, if it is there.
- **`key_ops`** is an array with `verify` in it, if it is there.
- **`alg`** is `EdDSA` or `Ed25519`, if it is there.
- **`x`** is the base64url text of 32 bytes, without padding and with zero bits at the end.

Names and strings are compared byte for byte after their escapes are read. None of the members above may occur
twice. RFC 7517 leaves a choice between refusing an object with repeated names and taking the last one. Here a
repeated name that the library reads spoils the key, and one that it does not read has no effect.

These are decisions, and the RFCs allow others:

- **Everything that is no candidate is passed over**: keys of other types, keys without a key id, and elements
  that are no objects. RFC 7517 section 5 says that keys of an unknown type SHOULD be ignored. So an RSA key with
  the same key id does no harm.
- **Two candidates are refused**, also if only one of them is usable, and also if they are the same key twice.
  Nothing says which one is meant.
- **A single candidate that is not usable is refused with the reason**, not passed over in silence.
- **`alg` may be `Ed25519`.** [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864) registers this name for the same
  algorithm, and its section 5 says that keys carry it. `crv` already settles the curve. This is about the key
  only: `stack_jwt` takes only tokens whose own `alg` is `EdDSA`.
- **A `d` has a refusal of its own, `Private`**, whatever its value is. Take it as an alarm. If a private key was
  published, whoever read it can sign, so the key has to be withdrawn. Only the candidate is looked at: a `d` in
  another key of the set is not reported.

## Refusals

| `Refusal` | `find_ed25519` | `read_ed25519` |
|---|---|---|
| `Malformed` | Not a JSON object with one `keys` that is an array | Not a JSON object |
| `NoKey` | No candidate | Never |
| `TwoKeys` | Two or more candidates | Never |
| `OtherType` | Never | `kty` is not `OKP`, or `crv` is not `Ed25519` |
| `Private`, `Use`, `Operations`, `Algorithm`, `PublicKey` | This is wrong with the one candidate | This is wrong with the key |

If several things are wrong, the contract says that the reason given is true, not that it is the first one.

`NoKey` can mean that the server has a new key since you fetched the set. Before you fetch it again, limit how
often: whoever sends a token chooses its key id.

## What is left to you

- Nothing checks that the 32 bytes are a point on the curve, or that they are not one of the weak keys, such as
  32 zero bytes. `verify_ed25519` does what RFC 8032 says with them.
- Which issuer a key set belongs to. Keep one set for each issuer, and name that issuer in the policy.
- `x5u`, `x5c`, `x5t` and all other members are not read. So a certificate beside the key is not compared with it.
- `key_ops` may have other operations beside `verify`, repeated ones too, and `use` and `key_ops` are checked each
  on its own.
- JSON that nests more than 128 deep is refused.

## For a proof that uses this library

- `Lemmas.Keys` has `find-once` and `reads-once`: a set has at most one key for a key id, and a document at most
  one key. `find-faultless` and `reads-faultless` say that no reason for a refusal fits where there is a key.
- `Lemmas.Canonical` has `key_json-reads`: for any 32 bytes, the text that the thumbprint is made of is a usable
  key with these bytes. So `read_ed25519` gives them back.
- `Lemmas.Examples` has `a3-thumbprint`: the thumbprint in RFC 8037 appendix A.3, computed from the definitions.

## Check the examples

From the Core root, run `python3 -B jwk/tests/reference.py`. It needs no Rattle compiler. It checks the
[generated cases](tests/src/cases.rt) against a model that uses Python's `json`, `base64` and `hashlib`, and the
models in [`jwt/tests`](../jwt/tests/reference.py) and [`ed25519/tests`](../ed25519/tests/reference.py). The cases
are RFC 8037 appendix A.1 to A.3, the key set of RFC 7517 appendix A.1, keys and sets with one thing wrong, 40 sets
of mixed types in random order, and tokens that are checked with a key from a set. The test keys are public, so
never use them for anything else.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //jwk/tests:jwk_vectors
bash jwk/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number of the first that fails. The
[negative control](tests/wrong/src/lib.rt) falls back to another key when the key id is unknown. The prover has to
refuse it, at the clause `found` and nowhere else.
