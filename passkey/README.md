# stack_passkey

Checks a passkey login on the server: "Verifying an Authentication Assertion", section 7.2 of
[Web Authentication Level 3](https://www.w3.org/TR/webauthn-3/), W3C Recommendation of 25 August 2026. Keys are
ES256 on P-256 or EdDSA with Ed25519. It also reads such a key from the COSE form in which registration
delivers it.

Each public function is proved against a [definition](specs/Defs.antt), for every input. Nothing allocates and
nothing can panic. Signatures come from [`stack_p256`](../p256) and [`stack_ed25519`](../ed25519), and JSON from
[`stack_json`](../json).

**Read this before use.**

- **The library is not audited. Do not protect real secrets with it.**
- **The proofs cover the output, not timing or other side channels.**
- **No theorem here is about security.** That ES256 and Ed25519 signatures are hard to forge, and that SHA-256 has
  no collisions in practice, are assumptions.
- **`verify` covers steps 8 to 18 and 20 to 22. The other steps are [left to you](#what-is-left-to-you)**, and a
  login is not safe without them.
- Registration is in [`stack_enroll`](../enroll). `decode_cose_key` reads a key and does not check where it came from.
- RS256 (RSA), ES384, ES512 and Ed448 are not here.

## Use

```rattle
use stack_passkey::{Policy, Refusal, verify};

// record: what you stored for the credential id in the response, after you saw that it is the user's.
// challenge: the random bytes that you sent for this login, now deleted from your store.
let policy = Policy::new(b"example.org", b"https://example.org");
match verify(&record.key, &policy, &challenge, record.sign_count, authenticator_data, client_data, signature) {
    Ok(login) => { /* store login.sign_count and login.backed_up, and let the user in */ }
    Err(Refusal::SignCount(login)) => { /* perhaps a cloned key: see below */ }
    Err(_) => { /* refuse */ }
}
```

| Function | Contract |
|---|---|
| `verify(key, policy, challenge, stored_count, authenticator_data, client_data, signature) -> Result<Login, Refusal>` | `Ok` exactly if `specs.Accepted` holds, and then the login is `specs.login_of authenticator_data`. `Err(why)` only if `specs.Because why` holds |
| `decode_cose_key(bytes) -> Option<PublicKey>` | `Some(key)` exactly if `bytes` is `specs.cose_of key` and `specs.KeyRight key` holds |
| `Policy::new(rp_id, origin) -> Policy` | The user has to be verified, and the login is not in a frame of another site |

None of them has a `requires`. `challenge` is the bytes before base64url, and the three parts of the response are
bytes too: decode them first if the browser sent text. `Login` has the new sign count and the flags for user
verification, backup eligibility and backup state.

## What makes a login right

`specs.Accepted` is a record, and each line of it can be read on its own, next to the step of section 7.2 that it
stands for.

| Step | What has to hold |
|---|---|
| 8, 9 | The client data is a JSON object in UTF-8, after one leading byte order mark if there is one |
| 10 | `type` is `webauthn.get` |
| 11 | `challenge` is the base64url form of your challenge |
| 12 | `origin` is the origin in the policy, byte for byte |
| 13 | `crossOrigin` is absent or `false`. With a `top_origin` in the policy it can be `true` |
| 14 | `topOrigin` is absent. With a `top_origin` in the policy it can be that one |
| 15 | The authenticator data starts with the SHA-256 hash of the RP ID |
| 16 | The user was present (UP) |
| 17 | The user was verified (UV), if the policy requires it |
| 18 | A key that is backed up (BS) is eligible for backup (BE) |
| 20, 21 | The signature is right for the authenticator data and the SHA-256 hash of the client data |
| 22 | The new sign count is greater than the stored one, or both are zero |

Where the standard leaves room, or this library is stricter:

- **Repeated names.** None of `type`, `challenge`, `origin`, `crossOrigin` and `topOrigin` occurs twice, after
  escapes are read. Two JSON parsers could disagree about such a text. Other names have no effect, repeated or not,
  because the standard says that members can be added.
- **Bytes that are not UTF-8** are refused. The decoder in the standard would replace them.
- **JSON** nests at most 128 deep. `crossOrigin` is `true` or `false` and nothing else.
- **Form of the authenticator data.** It has no attested credential data, and its length fits the flag for
  extensions, as section 6.1 says. Extension data is signed but not read, so it may be anything. The two reserved
  flags are ignored.
- **Lengths.** At most 1024 bytes of authenticator data and 768 of challenge. These limits are ours, and the clause
  `limits` of `verify` gives the two public constants for them. Client data has no limit here, so limit the size of a
  request before you call.
- **One origin.** A site with several origins calls `verify` with the policy of the one that it expects.
- **Frames.** `top_origin` takes an origin and not a yes or no, since step 14.2 compares it. A login with
  `crossOrigin` true and no `topOrigin` passes if the policy has a top origin, because Level 2 of
  the standard had no `topOrigin`. So then you do not know which page had the frame.
- **The `appid` extension** for old U2F keys, which changes step 15, is not here.

## What is left to you

- **The challenge.** Make at least 16 random bytes for every login, keep them on the server, accept them once, and
  let them expire. `verify` remembers nothing, and it accepts a short or empty challenge if you pass one. Without a
  fresh challenge, an old login can be sent again.
- **The credential** (steps 5 and 6). Look up the key by the credential id in the response. See that the credential
  belongs to the user who logs in, that `userHandle` names that user, and that the id was in `allowCredentials` if
  you sent that list.
- **The record** (step 24). After `Ok`, store the new sign count and the backup state. Two logins at the same time
  can both pass against the same stored count, so read and store it in one transaction.
- **Backup eligibility** (step 19). If you use it, compare `login.backup_eligible` with the value at registration. It
  never changes for a credential.
- **Extensions** (step 23), from the browser and in the authenticator data.
- **TLS**, sessions after the login, and limits on how often someone can try.
- **Registration** (section 7.1), with the check that a credential id is not taken yet.

## Refusals

The code checks the signature before it reads any JSON. The contract cannot state an order, but it does state this:
**every refusal other than `TooLong` and `Signature` means that the signature is right** for this key and these
bytes. So an answer such as `Origin` or `NotVerified` goes only to someone who has a signature by that key.

`SignCount(login)` says still more: all else is right, and only the count is not. The standard calls that a
"signal, but not proof" that the authenticator was cloned, and leaves the decision to the server. Refuse the login
unless you have a rule for this case. An authenticator without a counter always sends zero, which passes as long
as the stored count is zero.

If several things are wrong, the contract says that the reason given is true, not that it is the first one. Each
reason is defined in `specs.Because`. Tell the sender only that the login was refused.

## Keys and signatures

`decode_cose_key` takes `credentialPublicKey` of section 6.5.1, a COSE_Key (RFC 9052 and RFC 9053) in the canonical
form of CTAP2. Each key has one text: 77 bytes for ES256 on P-256 and 42 for EdDSA with Ed25519. Another order, a
compressed point, another algorithm and extra bytes are all refused. Cut the key out of the attested credential
data first.

- A P-256 key is checked to be a point of the curve. Whether an Ed25519 key is a point shows only in `verify`, which
  refuses every signature for one that is not.
- **An Ed25519 key of small order is not refused here**, and the standard does not ask for it. Anyone can make signatures
  for such a key, so anyone can log in to the account that has it. It can only get into your records by a registration.
  [`stack_enroll`](../enroll) and [`stack_attest`](../attest) refuse it there. But `stack_enroll` accepted it up to version
  0.24.0, and other libraries may accept it. `decode_cose_key` accepts it too. So for a key that was registered with one of
  those, ask `stack_ed25519::has_small_order`. If it is true, remove the credential.
- ES256 signatures are in DER, in the one form that DER allows. If (r, s) is right then so is (r, n - s), as in the
  standard for ECDSA. Do not use a signature as an identifier.

## For a proof that uses this library

- `Lemmas.Rules` has `accepted-faultless`: no reason for a refusal fits a right login.
- `Lemmas.Examples` has `vector-accepted`: the ceremony of section 16.2 of the standard is right by the definitions
  alone. The checker computes the JSON, the hashes and the ES256 signature. `vector-key` does the same for the COSE
  form of its key.
- `log_in` in the [tests](tests/src/main.rt) is a small program that proves, from the contract, that with the strict
  policy whoever gets in was verified.

## Check the examples

From the Core root, run `python3 -B passkey/tests/reference.py`. It needs no Rattle compiler. It checks the
[generated cases](tests/src/cases.rt) against a model that uses Python's `json` and `hashlib` and the signature models
of [`p256/tests`](../p256/tests/reference.py) and [`ed25519/tests`](../ed25519/tests/reference.py). The cases are the
eleven ceremonies for ES256 and EdDSA with Ed25519 in section 16 of the standard ([source](tests/VECTORS.txt)), and
logins made with test keys, with each refusal among them. The test keys are public, so never use them for
anything else.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //passkey/tests:passkey_vectors
bash passkey/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number of the first that fails. Number 255 is the
small program above. The [negative control](tests/wrong/src/lib.rt) is a login that ignores the origin. The prover
has to refuse it, at the clause `accepted` and nowhere else.
