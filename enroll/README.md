# stack_enroll

Checks the registration of a passkey on the server: "Registering a New Credential", section 7.1 of
[Web Authentication Level 3](https://www.w3.org/TR/webauthn-3/), W3C Recommendation of 25 August 2026. Keys are
ES256 on P-256 or EdDSA with Ed25519, and the attestation format is `none`. Logins are in
[`stack_passkey`](../passkey), which takes the key and the sign count that come out here.

`verify` is proved against a [definition](specs/Defs.antt), for every input. Nothing allocates and nothing can
panic. JSON comes from [`stack_json`](../json), the form of a key from `stack_passkey`, and the order of a key from
[`stack_ed25519`](../ed25519).

**Read this before use.**

- **The library is not audited. Do not protect real secrets with it.**
- **The proofs cover the output, not timing or other side channels.**
- **No theorem here is about security.** That SHA-256 has no collisions in practice is an assumption.
- **No signature is checked.** A registration without attestation has none. So nothing here shows that the sender
  has the private key, or what kind of device made it. The first login shows the former.
- **Ask the browser for the attestation `none`**, which is the default. [Other formats are
  refused](#other-attestation-formats), and so are some authenticators that attest for themselves.
- **Ed25519 keys of small order are refused**, which the standard does not ask for. Versions up to 0.24.0 accepted them, so
  [check the keys that you have stored](#keys-of-small-order).
- **Some steps are [left to you](#what-is-left-to-you)**, and a registration is not safe without them.
- RS256 (RSA), ES384, ES512 and Ed448 are not here.

## Use

```rattle
use stack_enroll::{Algorithms, verify};
use stack_passkey::Policy;

// challenge: the random bytes that you sent for this registration, now deleted from your store.
let policy = Policy::new(b"example.org", b"https://example.org");
match verify(&policy, Algorithms::all(), &challenge, client_data, attestation_object) {
    Ok(found) => { /* if nobody has found.credential_id yet, store the registration for this user */ }
    Err(_) => { /* refuse */ }
}
```

| Function | Contract |
|---|---|
| `verify(policy, algorithms, challenge, client_data, attestation_object) -> Result<Registration, Refusal>` | `Ok(found)` exactly if `specs.Accepted` holds for `found`. `Err(why)` only if `specs.Because why` holds |
| `Algorithms::all() -> Algorithms` | ES256 and Ed25519 are both allowed |

Neither has a `requires`. `challenge` is the bytes before base64url, and the two parts of the response are bytes
too: decode them first if the browser sent text. `policy` is the one that `stack_passkey::verify` takes, and
`algorithms` has to match the `pubKeyCredParams` that you sent.

`Registration` has the public key, the credential id as a slice of the attestation object, the AAGUID, the sign
count, and the flags for user verification, backup eligibility and backup state.

## What makes a registration right

`specs.Accepted` is a record, and each line of it can be read on its own, next to the step of section 7.1 that it
stands for.

| Step | What has to hold |
|---|---|
| 5, 6 | The client data is a JSON object in UTF-8, after one leading byte order mark if there is one |
| 7 | `type` is `webauthn.create` |
| 8 | `challenge` is the base64url form of your challenge |
| 9 | `origin` is the origin in the policy, byte for byte |
| 10 | `crossOrigin` is absent or `false`. With a `top_origin` in the policy it can be `true` |
| 11 | `topOrigin` is absent. With a `top_origin` in the policy it can be that one |
| 13 | The attestation object is the canonical CBOR map of `fmt`, `attStmt` and `authData`, and nothing else |
| 14 | The authenticator data starts with the SHA-256 hash of the RP ID |
| 15 | The user was present (UP) |
| 16 | The user was verified (UV), if the policy requires it |
| 17 | A key that is backed up (BS) is eligible for backup (BE) |
| 20 | The key is for an algorithm that you allow |
| 21, 22 | The format is `none` and its statement is the empty map |
| 25 | The credential id has at most 1023 bytes |
| none | The key is not an Ed25519 key of small order |

Step 12 hashes the client data for the attestation statement. The format `none` does not use that hash, so it is
not computed.

Where the standard leaves room, or this library is stricter:

- **Client data** is read as in `stack_passkey`: no repeated name among the five that count, no bytes that are not
  UTF-8, at most 128 levels, one origin, and a top origin in the policy for frames.
- **Ed25519 keys of small order** are refused. [See below](#keys-of-small-order).
- **Canonical CBOR.** Section 2.4 requires the canonical form of CTAP2, so there is one text for each authenticator
  data, and the code compares with it. Another order of the members or a longer form of a length is refused.
- **Presence.** Step 15 does not require UP when the browser was asked with `mediation: "conditional"`. That case is
  not here, and UP is always required.
- **Lengths.** At most 768 bytes of challenge and 65535 of authenticator data. These limits are ours. Client data
  has no limit here, so limit the size of a request before you call. The clause `limits` of `verify` gives the values of
  `MAX_CHALLENGE` and `MAX_CREDENTIAL_ID`.
- **Short credential ids** are accepted, also an empty one. Section 4 of the standard says that authenticators make ids of
  at least 16 bytes, or ids that are an encrypted key source. Section 7.1 has no step that checks it: step 25 has only
  the upper limit. If you want a lower limit, look at the length of `found.credential_id`.
- **The two reserved flags** are ignored.

### Keys of small order

Eight Ed25519 public keys have small order: 8 times the point is the neutral point. For such a key anyone can write a
signature that is right for any text. So anyone could log in to the account that registered it. Neither the standard nor
RFC 8032 refuses these keys. This library does, with the reason `WeakKey`. The definition is `has_small_order` of
[`stack_ed25519`](../ed25519). Keys on P-256 are never refused for this.

- **Keys that you have already** are not checked by this. Versions up to 0.24.0 accepted them, other libraries may too, and
  [`stack_passkey`](../passkey) still accepts them at a login, as the standard does. Go through the Ed25519 keys in your
  store once and ask `stack_ed25519::has_small_order`. If it is true, remove that credential.
- **Bytes that are no point** are not refused here. Among them are six other ways to write such a point, which some programs
  read and RFC 8032 does not. No login with such a key is ever right.

The code asks this last, because it needs arithmetic on the curve. So every registration that was refused before has the
same reason as before. The contract does not promise the order.

### Other attestation formats

Every format other than `none` is refused. The reason is `Format` if the object starts with the canonical form of `fmt`
and the whole name of another format: 1 to 32 printable ASCII characters without `"` and `\`, as section 8.1 demands.
In every other case it is `AttestationObject`: if the object ends before the end of the name, if the format is no text,
or if a name, also `none`, is written with a longer head than it needs.

Step 22 asks the server to check the statement and has no
exception for a server that does not care. The end of section 7.1 lets a server treat an attestation that it does
not trust like none at all, but that comes after the check. Accepting a statement unread would also need a parser
for arbitrary CBOR, to find where it ends.

If the server asks for the attestation `none`, the browser replaces the statement with an empty one and the
format with `none`. There is **one exception** in the standard: an authenticator with self attestation, which is the
format `packed` without certificates (`x5c`), and with an AAGUID of zeros. The browser passes that on as it is, and
it is refused here with `Format`. [`stack_attest`](../attest) checks that one: ask it after this library.
It does not make your server stricter, because the sender chooses the format.

### Extensions

With the flag for extensions (ED) set, at least one byte has to follow the key. Without it, nothing may follow.
What follows is not read, so it may be anything, and it is not returned. No CBOR has to be read to know where it
lies: a key has 77 or 42 bytes, and the extension data reaches to the end of the authenticator data, whose length is
in the attestation object.

## What is left to you

- **The challenge.** Make at least 16 random bytes for every registration, keep them on the server with the user
  they are for, accept them once, and let them expire. `verify` remembers nothing, and it accepts a short or empty
  challenge if you pass one.
- **That the credential id is new** (step 26). Refuse an id that any user has already. Since no signature is checked,
  someone who knows another user's credential id and public key could otherwise register them for their own
  account. Look and store in one transaction.
- **Whom it belongs to.** Store the credential for the user who started this registration, and be sure who that is:
  whoever can add a passkey to an account can log in to it.
- **The record** (steps 27 and 29). Store the credential id, the key, the sign count, and the flags for user
  verification, backup eligibility and backup state.
- **Trust in the authenticator** (steps 23 and 24). There is none here. The AAGUID is what the sender says it is, so
  use it for a display name at most.
- **Rules for backup** (steps 18 and 19), if you have any.
- **Extensions** (step 28), from the browser and in the authenticator data.
- **TLS**, and limits on how often someone can try.

## Refusals

If several things are wrong, the contract says that the reason given is true, not that it is the first one. Each
reason is defined in `specs.Because`. Nothing is signed, so anyone can cause any of them.

| Refusal | Meaning |
|---|---|
| `TooLong` | The challenge has more than 768 bytes |
| `ClientData` | The client data is not a JSON object |
| `WrongType`, `Challenge`, `Origin`, `CrossOrigin`, `TopOrigin` | That member is not right |
| `Format` | The attestation object names another format than `none`. What follows the name was not looked at |
| `AttestationObject` | It is not the canonical form of an object with the format `none` |
| `AuthenticatorData` | It has no credential, or ends before the end of the credential id |
| `CredentialId` | The credential id is longer than 1023 bytes |
| `PublicKey` | No key that this library can read follows the credential id |
| `Extensions` | The flag for extensions and what follows the key do not fit |
| `Algorithm` | You do not allow the algorithm of the key |
| `RpId`, `NotPresent`, `NotVerified`, `BackupState` | The hash or that flag is not right |
| `WeakKey` | The key is an Ed25519 key of small order, for which anyone can sign |

A P-256 key is checked to be a point of the curve. Whether an Ed25519 key is a point shows only at a login, which
then always fails.

## For a proof that uses this library

- `Lemmas.Rules` has `accepted-key`: the key of a right registration satisfies `KeyRight` of `stack_passkey`, so it is
  in the form that the check of a login needs. `accepted-id` bounds the length of the credential id, and `accepted-strong`
  says that the key is no Ed25519 key of small order.
- `accepted-faultless`, in the same place, says that no reason for a refusal fits a right registration, and
  `accepted-once` that there is only one right answer.
- `Lemmas.Weak` writes the rule for keys of small order out, in both directions. `steps-enough` says that the steps of the
  standard and a key that is not of small order are all that right authenticator data needs.
- `Lemmas.Examples` has `vector-accepted`: the registration of section 16.2 of the standard is right by the
  definitions alone. The checker computes the JSON, the hash and the equation of the curve.
- `enroll` in the [tests](tests/src/main.rt) is a small program that proves, from the contract, that with the strict
  policy the user was verified, the key satisfies `KeyRight`, and it has no small order.

## Check the examples

From the Core root, run `python3 -B enroll/tests/reference.py`. It needs no Rattle compiler. It checks the
[generated cases](tests/src/cases.rt) against a model that uses Python's `json` and `hashlib`, a small general CBOR
decoder, and the curve models of [`p256/tests`](../p256/tests/reference.py) and
[`ed25519/tests`](../ed25519/tests/reference.py). The cases are the eleven ceremonies for ES256 and EdDSA with Ed25519
in section 16 of the standard ([source](tests/VECTORS.txt)), and registrations made with test keys, with each refusal
among them. Only four of the eleven have the format `none`. Each of the other seven has to be refused, and there is a
second case for it with the format `none`, an empty statement and the same authenticator data. The only ceremony for
Ed25519 is one of those seven. Two cases go on to the login of the same ceremony, with the key that the registration
gave. Eight cases have the eight keys of small order, and six have the other ways to write one. The test keys are
public, so never use them for anything else.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //enroll/tests:enroll_vectors
bash enroll/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number of the first that fails. Number 255 is the
small program above. The [negative control](tests/wrong/src/lib.rt) is a registration that ignores the origin. The
prover has to refuse it, at the clause `accepted` and nowhere else.
