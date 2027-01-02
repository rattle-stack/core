# stack_attest

Checks the registration of a passkey with **self attestation** on the server: "Registering a New Credential", section 7.1
of [Web Authentication Level 3](https://www.w3.org/TR/webauthn-3/), W3C Recommendation of 25 August 2026, with the
attestation format `packed` of section 8.2 in the case where `x5c` is not present. Keys are ES256 on P-256 or EdDSA with
Ed25519. The format `none` is in [`stack_enroll`](../enroll), and logins are in [`stack_passkey`](../passkey).

`verify` is proved against a [definition](specs/Defs.antt), for every input. Nothing allocates and nothing can panic.

**Read this before use.**

- **A statement with `x5c`, a chain of certificates, is always refused.** There is no X.509 library here, so this library
  cannot check an attestation by the maker of a device. The reason is `Certificates` if the rest of the object is in its
  right form. The contract does not promise that, because `AttestationObject` is true as well.
- **The library is not audited. Do not protect real secrets with it.**
- **The proofs cover the output, not timing or other side channels.**
- **No theorem here is about security.** That nobody can forge a signature is an assumption, and that SHA-256 has no
  collisions in practice is another.
- **Self attestation says nothing about the device.** [See below](#what-self-attestation-shows).
- **Some steps are [left to you](#what-is-left-to-you)**, and a registration is not safe without them.
- RS256 (RSA), ES384, ES512 and Ed448 are not here. Ask for -7 and -8 in `pubKeyCredParams`, not for -9 (ESP256) or -19
  (Ed25519): a key with one of those is refused.
- **If you also accept the format `none`, you have only what `none` gives.** The sender chooses the format.

## Use

Self attestation shows something only to a server that refuses the format `none`. The sender chooses the format, and no
signature covers it. So on a server that takes both, somebody who cannot sign sends `none`, and every registration there has
only the protection of `none`, whichever library you ask first.

A server can still meet both forms. A browser that was asked for no attestation sends `none`, but it passes on self
attestation with an AAGUID of zeros (section 5.1.3). To accept those registrations too, ask `stack_enroll` first, and this
library if the reason is `Format`. That lets more authenticators in, and makes nothing stricter. To see that the sender has
the private key, ask for a login with the new passkey and a new challenge, and check it with `stack_passkey`.

```rattle
use stack_enroll::Algorithms;
use stack_passkey::Policy;

// challenge: the random bytes that you sent for this registration, now deleted from your store.
let policy = Policy::new(b"example.org", b"https://example.org");
match stack_attest::verify(&policy, Algorithms::all(), &challenge, client_data, attestation_object) {
    Ok(found) => { /* if nobody has found.credential_id yet, store the registration for this user */ }
    Err(_) => { /* refuse */ }
}
```

| Function | Contract |
|---|---|
| `verify(policy, algorithms, challenge, client_data, attestation_object) -> Result<Registration, Refusal>` | `Ok(found)` exactly if `specs.Accepted` holds for `found`. `Err(why)` only if `specs.Because why` holds |

It has no `requires`. The arguments are those of `stack_enroll::verify`, and so is `Registration`, whose credential id is a
slice of the attestation object. The [README of `stack_enroll`](../enroll/README.md) explains them.

## What self attestation shows

The signature is made with the private key of the new credential, over the authenticator data and the hash of the client
data. The client data has your challenge. So after `Ok`, if signatures cannot be forged:

- **It shows that the key signed this registration.** Someone who only knows the credential id and the public key of
  another user cannot register them for their own account. With the format `none` they can try (note at step 26), also on a
  server that accepts both forms.
- **It does not show what made the key.** Any program can make a key and sign for itself. The AAGUID is what the sender
  says it is, the flags are too, and so is "user verified".
- **It does not show that the key is well kept,** or that nobody else has it.
- **It does not show that the credential id is the sender's.** Anyone can sign for the id of another user with a key of their
  own. If you then replace the old record, that user is locked out. So refuse an id that you know already, also here.

## What makes a registration right

`specs.Accepted` is a record, and each line of it can be read on its own. Steps 5 to 11, 14 to 17, 20 and 25 are those of
`stack_enroll`: the record uses `ClientRight` and `AuthenticatorRight` from there, and their choices and limits apply here
too. So does its rule against Ed25519 keys of small order. These are the others.

| Step | What has to hold |
|---|---|
| 13 | The attestation object is the canonical CBOR map of `fmt`, `attStmt` and `authData`, and nothing else |
| 21 | `fmt` is `packed` |
| 22 | The statement is the map of `alg`, an integer, and `sig`, a byte string, and nothing else |
| 22 | `alg` is the algorithm of the key in the authenticator data: -7 for ES256 and -8 for EdDSA |
| 12, 22 | `sig` is right for that key, over the authenticator data and then the SHA-256 hash of the client data |

An ES256 signature is an `Ecdsa-Sig-Value` in DER, and only its one DER form is accepted. An Ed25519 signature has 64 bytes.

Where this library is stricter than the standard:

- **Ed25519 keys of small order are refused.** Neither the standard nor RFC 8032 asks for this. For such a key everybody can
  write a signature that is right for any text. So self attestation would show nothing, and everybody could log in to the
  account later. The check is that of [`stack_enroll`](../enroll/README.md#keys-of-small-order), and the reason is
  `Common(WeakKey)`. Up to version 0.24.0 this library had a check and a reason `WeakKey` of its own.
- **Limits.** At most 768 bytes of challenge and 2048 of authenticator data. The longest credential id and a key on P-256 take
  1155 bytes of authenticator data, so 893 are left for extensions. Client data has no limit, so limit the size of a
  request before you call.

The function keeps two buffers of about 2 KiB on the stack.

### The order of the members

Section 2.4 asks for the canonical CBOR of CTAP2, and [`stack_cbor`](../cbor) has the deterministic form of RFC 8949,
section 4.2.1. They sort the names of a map in different ways. CTAP2 puts the shorter name first and then compares bytes,
which RFC 8949 describes in section 4.2.3. Section 4.2.1 compares the bytes of the encoded names. For text of fewer than 24
bytes the first encoded byte has the length, so the two orders are the same. All names here are that short:

- `fmt` (63), `attStmt` (67), `authData` (68) in the object. Section 6.5.4 prints them in another order, which is refused.
- `alg` (63 61), `sig` (63 73), `x5c` (63 78) in the statement.

The CTAP2 document itself could not be opened when this was written. Its rule is taken from the comments of two
implementations, Chromium's `components/cbor/writer.h` and `fxamacker/cbor`, and the object of section 16.3 agrees with it.

## What is left to you

Everything in [the list of `stack_enroll`](../enroll/README.md#what-is-left-to-you): a fresh random challenge that is used
once, that the credential id is new, whom it belongs to, the record, rules for backup, extensions, and TLS. And two more:

- **Whether you accept the format `none` too** (step 24). If you do, no registration shows that its key signed it.
- **Whether self attestation is enough for you** (step 24). If you need to know the kind of device, it is not.

## Refusals

If several things are wrong, the contract says that the reason given is true, not that it is the first one. Each reason is
defined in `specs.Because`.

| Refusal | Meaning |
|---|---|
| `Format` | The attestation object is a CBOR map whose `fmt` is another text than `packed` |
| `Certificates` | The format is `packed`, and the statement has a member `x5c`, whatever is in it |
| `AttestationObject` | It is not the canonical form of an object with self attestation. This is true for the two above as well |
| `DataTooLong` | The authenticator data has more than 2048 bytes |
| `Common(step)` | A step that does not depend on the format is not right. `step` is the reason of `stack_enroll`, and never its `Format` or `AttestationObject`. `Common(WeakKey)` is for an Ed25519 key of small order, for which anyone can sign |
| `OtherAlgorithm` | `alg` is not the algorithm of the key |
| `Signature` | The signature is not right for this key and these bytes, or it is malformed |

## How it works

`stack_enroll` takes an attestation object and has no function for the authenticator data alone. So `verify` cuts the
authenticator data out of the object, writes an object of the format `none` with it into a buffer, and gives that to
`stack_enroll::verify`. This is not visible in the contract: the definitions speak of the object that you passed. Then it
checks the algorithm and the signature.

## For a proof that uses this library

- `Lemmas.Rules` has `accepted-signed`: the key of a right registration has signed its authenticator data.
  `accepted-strong` says that it is no Ed25519 key of small order. `accepted-key` and `accepted-id` are as in `stack_enroll`.
- `accepted-faultless`, in the same place, says that no reason for a refusal fits a right registration, and
  `accepted-once` that there is only one right answer.
- `Lemmas.Closing` writes the definitions out with the bytes of the standard. `accepted-enough` and `enough-accepted` give
  all that a right registration needs, in both directions, with every byte of the object. Other lemmas do the same for each
  reason. `none-other` says that each object of the format `none` has the reason `Format`, and `chain-certified` that
  each statement with `alg`, `sig` and an array `x5c` has the reason `Certificates`.
- `Lemmas.Examples` has `vector-accepted`: the registration of section 16.3 of the standard is right by the definitions
  alone. The checker computes the JSON, the hashes and the signature.

## Check the examples

From the Core root, run `python3 -B attest/tests/reference.py`. It needs no Rattle compiler. It checks the 200
[generated cases](tests/src/cases.rt) against a model that uses the one of [`enroll/tests`](../enroll/tests/reference.py)
and its own reading of the statement.

- **Official:** the eleven registrations for ES256 and Ed25519 in section 16 of the standard
  ([source](tests/VECTORS.txt)). Only section 16.3, with ES256, has self attestation. The others are refused, two of them
  for their certificates.
- **Ours:** all others, made with test keys, with each refusal among them. **The standard has no self attestation with
  Ed25519,** so every right case for Ed25519 is ours. One of them signs the data of section 16.11 with the private key that
  the standard gives for it. Eight have the eight keys of small order, each with a signature that is right for it and that
  anyone can write. Each has to be refused as `Common(WeakKey)`.

The test keys are public, so never use them for anything else. One case goes on to the login of section 16.3, with the key
that the registration gave.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //attest/tests:attest_vectors
bash attest/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number of the first that fails. Number 255 is the small
program `enroll` in the [tests](tests/src/main.rt), which proves from the contract that the key has signed. The [negative
control](tests/wrong/src/lib.rt) is a registration that ignores the signature in the statement. The prover has to refuse
it, at the clause `accepted` and nowhere else.
