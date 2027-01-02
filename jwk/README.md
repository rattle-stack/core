# stack_jwk

Finds a public key in a JSON Web Key Set, the document that a login server publishes at its `jwks_uri`
([RFC 7517](https://www.rfc-editor.org/rfc/rfc7517)). It reads keys for Ed25519, with the key type OKP of
[RFC 8037](https://www.rfc-editor.org/rfc/rfc8037), and keys for P-256, with the key type EC of
[RFC 7518](https://www.rfc-editor.org/rfc/rfc7518) section 6.2. It stands between `key_id` and `verify_ed25519` or
`verify_es256` of [`stack_jwt`](../jwt).

Each public function is proved against a [definition](specs/Defs.antt), for every input. Nothing allocates and
nothing can panic. JSON comes from [`stack_json`](../json), base64url from [`stack_jws`](../jws), the
check of a P-256 point from [`stack_p256`](../p256), and SHA-256 from [`stack_sha256`](../sha256).

**Read this before use.**

- **The library is not audited. Do not protect real secrets with it.**
- **It fetches nothing. A key set is only as trustworthy as the connection that it came over.** Get it over HTTPS,
  from an address in your own configuration and never from one that a token names.
- **The proofs cover the output, not timing or other side channels.** All that is read here is public.
- Other keys (RSA, EC on other curves, X25519, Ed448), private keys and encrypted key sets are not here.

## Use

```rattle
use stack_jwk::find_ed25519;
use stack_jwt::{key_id, verify_ed25519};

let Some(size) = key_id(token, &mut name) else { return None; };
let Ok(key) = find_ed25519(set, name.split_at(size).0) else { return None; };
let Ok(claims) = verify_ed25519(&key, token, &policy, now, &mut out) else { return None; };
```

`check` in the [tests](tests/src/main.rt) is this program. Its contract, proved from those of the three functions,
says that an accepted token was signed with the one key that the set has for the token's key id. For tokens with
ES256, use `find_p256` and `verify_es256` in the same way, as `check_p256` there does. Which of the two you call is
your decision. Do not let the `alg` of a token make it.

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
| `find_p256(set, kid) -> Result<[u8; 64], Refusal>` | The same as `find_ed25519` for `specs.P256For` and `specs.BecauseFindP256`. The key is x and then y |
| `read_p256(document) -> Result<[u8; 64], Refusal>` | The same as `read_ed25519` for `specs.ReadsP256` and `specs.BecauseReadP256` |
| `thumbprint(public_key) -> [u8; 32]` | The SHA-256 thumbprint of [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638). Some servers use its base64url text as the key id |
| `thumbprint_p256(public_key) -> [u8; 32]` | The same for a P-256 key. It does not check that the key is on the curve |

None of them has a `requires`.

## Which key is found

The set is a JSON object with one `keys`, which is an array. An element of it is a candidate if it is an object
whose `kid` is the key id, and whose `kty` and `crv` are right, each there once: `OKP` and `Ed25519` for
`find_ed25519`, `EC` and `P-256` for `find_p256`. **There has to be
one candidate and no other, and it has to be usable:**

- **`d`** is absent. It is the private key, and RFC 8037 section 2 forbids it in a public key.
- **`use`** is `sig`, if it is there.
- **`key_ops`** is an array with `verify` in it, if it is there.
- **`alg`** is `EdDSA` or `Ed25519` for an Ed25519 key and `ES256` for a P-256 key, if it is there.
- **`x`** is the base64url text of 32 bytes, without padding and with zero bits at the end.
- **`y`** is there in the same form, for a P-256 key. x and y are below p, and **the point is on the curve**. This is
  `valid_key` of `stack_p256`.

Names and strings are compared byte for byte after their escapes are read. None of the members above may occur
twice. RFC 7517 leaves a choice between refusing an object with repeated names and taking the last one. Here a
repeated name that the library reads spoils the key, and one that it does not read has no effect.

These are decisions, and the RFCs allow others:

- **Everything that is no candidate is passed over**: keys of other types, keys without a key id, and elements
  that are no objects. RFC 7517 section 5 says that keys of an unknown type SHOULD be ignored. So an RSA key with
  the same key id does no harm, and neither does a P-256 key when you ask for an Ed25519 key.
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

| `Refusal` | `find_ed25519`, `find_p256` | `read_ed25519`, `read_p256` |
|---|---|---|
| `Malformed` | Not a JSON object with one `keys` that is an array | Not a JSON object |
| `NoKey` | No candidate | Never |
| `TwoKeys` | Two or more candidates | Never |
| `OtherType` | Never | `kty` or `crv` is not the one that the function wants |
| `Private`, `Use`, `Operations`, `Algorithm`, `PublicKey` | This is wrong with the one candidate | This is wrong with the key |

`PublicKey` is about `x`, and for a P-256 key also about `y` and the point.

If several things are wrong, the contract says that the reason given is true, not that it is the first one.

`NoKey` can mean that the server has a new key since you fetched the set. Before you fetch it again, limit how
often: whoever sends a token chooses its key id.

## What is left to you

- For Ed25519, nothing checks that the 32 bytes are a point on the curve, or that they are not one of the weak keys, such as
  32 zero bytes. `verify_ed25519` does what RFC 8032 says with them, and for a weak key anyone can write a token.
  If others choose the keys, refuse one for which `stack_ed25519::has_small_order` is true.
- Which issuer a key set belongs to. Keep one set for each issuer, and name that issuer in the policy.
- `x5u`, `x5c`, `x5t` and all other members are not read. So a certificate beside the key is not compared with it.
- `key_ops` may have other operations beside `verify`, repeated ones too, and `use` and `key_ops` are checked each
  on its own.
- JSON that nests more than 128 deep is refused.

## For a proof that uses this library

- `Lemmas.Keys` has `find-once` and `reads-once`: a set has at most one key for a key id, and a document at most
  one key. `find-faultless` and `reads-faultless` say that no reason for a refusal fits where there is a key. For
  P-256 the names end in `-P256`. Names that end in `-on`, and definitions that end in `On`, take the curve as their
  first argument.
- `Lemmas.Canonical` has `key_json-reads`: for any 32 bytes, the text that the thumbprint is made of is a usable
  key with these bytes. So `read_ed25519` gives them back. `p256_json-reads` says it for every valid P-256 key.
- `Lemmas.Examples` has `a3-thumbprint` and `p256-thumbprint`: the thumbprints in RFC 8037 appendix A.3 and in
  [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449) section 6.1, computed from the definitions.

## Check the examples

From the Core root, run `python3 -B jwk/tests/reference.py`. It needs no Rattle compiler. It checks the [generated
cases](tests/src/cases.rt) against a model that uses Python's `json`, `base64` and `hashlib`, and the models in
[`jwt/tests`](../jwt/tests/reference.py), [`ed25519/tests`](../ed25519/tests/reference.py) and
[`p256/tests`](../p256/tests/reference.py). The cases are RFC 8037 appendix A.1 to A.3, the key set of RFC 7517
appendix A.1, the P-256 keys of RFC 7515 appendix A.3 and RFC 9449, keys and sets with one thing wrong, 40 sets of
mixed types in random order, and tokens that are checked with a key from a set. The test keys are public, so never use
them for anything else.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //jwk/tests:jwk_vectors
bash jwk/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number of the first that fails. The
[negative control](tests/wrong/src/lib.rt) falls back to another key when the key id is unknown. The prover has to
refuse it, at the clause `found` and nowhere else.
