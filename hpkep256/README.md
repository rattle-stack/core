# stack_hpkep256

HPKE, hybrid public key encryption, as [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180) defines it, with the curve
P-256. You encrypt to somebody's public key, and only the holder of the secret key can read it. Each public function is
proved equal to a [definition](specs/Defs.antt) written from the RFC, with its names and section numbers. Nothing
allocates and nothing can panic.

The KEM is DHKEM(P-256, HKDF-SHA256) `0x0010` and the KDF is HKDF-SHA256 `0x0001`. The AEAD is an argument: AES-128-GCM
`0x0001` or ChaCha20Poly1305 `0x0003`. There are base mode (`0x00`) and PSK mode (`0x01`). For X25519 there is
[`stack_hpke`](../hpke), whose functions have the same names.

**Read this before use.**

- **The library makes no random bytes.** Every seal and every setup on the sender's side takes `ephemeral`: 32 fresh
  random bytes for each call, never used before or after. Using them twice for the same recipient and `info` gives the
  same key and nonces twice. That gives the texts away, and with both AEADs others can then make messages too. No contract
  can check this. `ephemeral` also opens its message, so erase it after the call.
- **The proofs cover the output, not timing or other side channels.** The library is not audited. Do not protect real
  secrets with it.
- **Base mode does not say who sent a message.** Anyone with the public key can send one. In PSK mode, it was somebody who
  has the PSK.
- **A weak PSK can be guessed.** It must have at least 32 bytes of entropy, so a password will not do. Anyone can send
  messages made with guessed PSKs and see which one opens. `psk_id` can tell who the sender is, if you send it along.
- **Whoever gets the secret key later can read all old messages.** In PSK mode they need the PSK too. Change keys if that
  matters.
- **Anyone can send an old message again**, and `open_base` and `open_psk` open it again.
- **A lost message ends a context.** `open` then refuses all that follow. Notice the loss, and throw the context away.
- **A context goes one way.** Never seal answers with the sender's key and nonces. Export a key and a nonce for the answers,
  each with its own context, as below.
- **The length of a text is visible.** Pad it if that matters.
- **After a refused seal, `data` is still the plaintext.** Check the result before you send it.
- **Do not tell the other side why `open` refused.** The reasons are for you. Send one answer for all of them.
- **One secret, one use.** Do not use the secret of a signature or of another protocol here.

## Use

```rattle
use stack_hpkep256::{derive_key_pair, open_base, seal_base, setup_base_r, setup_base_s, Aead};

// The recipient, once. `seed` is 32 random bytes. Publish `public`, keep `secret`.
let Ok((secret, public)) = derive_key_pair(&seed) else { return false; };

// One message. `data` is encrypted in place.
let Ok((enc, tag)) = seal_base(Aead::Aes128Gcm, &ephemeral, &public, b"my app v1", aad, data) else { return false; };
// The recipient gets enc, data and tag.
let Ok(_) = open_base(Aead::Aes128Gcm, &enc, &secret, b"my app v1", aad, data, &tag) else { return false; };

// Many messages.
let Ok((enc, mut sender)) = setup_base_s(Aead::Aes128Gcm, &other_ephemeral, &public, b"my app v1") else { return false; };
let Ok(first_tag) = sender.seal(aad, first) else { return false; };      // number 0
let Ok(second_tag) = sender.seal(aad, second) else { return false; };    // number 1

// On the other side, in the same order.
let Ok(mut recipient) = setup_base_r(Aead::Aes128Gcm, &enc, &secret, b"my app v1") else { return false; };
let Ok(_) = recipient.open(aad, first, &first_tag) else { return false; };

// Secrets that both sides know, from either context. These are for the answer.
let mut key = [0u8; 16];
let Ok(_) = recipient.export(b"response key", &mut key) else { return false; };
let mut nonce = [0u8; 12];
let Ok(_) = recipient.export(b"response nonce", &mut nonce) else { return false; };
```

The RFC's `ct` is the encrypted text and then its 16-byte tag. Here they are two values. A public key and `enc` have 65
bytes: the byte 4, then x and y.

| Function | The definition that it equals |
|---|---|
| `public_key(secret) -> Result<[u8; 65], Refusal>` | `specs.pk`, section 7.1.1 |
| `derive_key_pair(ikm) -> Result<([u8; 32], [u8; 65]), Refusal>` | `specs.DeriveKeyPair`, section 7.1.3 |
| `setup_base_s(aead, ephemeral, recipient, info) -> Result<([u8; 65], SenderContext), Refusal>` | `specs.SetupBaseS`, section 5.1.1 |
| `setup_base_r(aead, enc, secret, info) -> Result<RecipientContext, Refusal>` | `specs.SetupBaseR` |
| `setup_psk_s`, `setup_psk_r` with `psk, psk_id` at the end | `specs.SetupPSKS` and `specs.SetupPSKR`, section 5.1.2 |
| `SenderContext::seal(aad, data) -> Result<[u8; 16], Refusal>` | `specs.ContextSeal`, section 5.2, and the number goes up by 1 |
| `RecipientContext::open(aad, data, tag) -> Result<(), Refusal>` | `specs.ContextOpen`, and the number goes up by 1 |
| `export(exporter_context, out) -> Result<(), Refusal>`, on both | `specs.Export`, section 5.3 |
| `seal_base`, `seal_psk` | `specs.SealBase` and `specs.SealPSK`, section 6.1 |
| `open_base`, `open_psk` | `specs.OpenBase` and `specs.OpenPSK`, section 6.1 |

None of them has a `requires`. The definitions give `Ok` with exact bytes or `Err` with a reason, for every input, and the
functions give the same. After a refusal, `data`, `out` and the context are as they were.

## When a function refuses

| Reason | When |
|---|---|
| `Secret` | Your own secret, or `ephemeral`, is 0, or n or more. That happens to about one in 2^32 random secrets. Take 32 new bytes |
| `Key` | The public key, or `enc`, is not 65 bytes that start with 4, a coordinate is p or more, or the point is not on the curve. Also if the product is the point at infinity |
| `Psk` | `psk` or `psk_id` is empty |
| `Long` | The text or `aad` is longer than the AEAD takes, or `out` has more than 8160 bytes |
| `Spent` | The context has used all its sequence numbers |
| `Tag` | The tag is not right. Something was changed, or the key, `info`, `aad`, mode or number is another one |
| `Pair` | No candidate of 256 is in range. Nobody knows an `ikm` for which that happens |

If there are two reasons, the definition says which comes first: `Psk`, `Secret`, `Key`, `Spent`, `Long`, `Tag`.

## The limits

| | AES-128-GCM | ChaCha20Poly1305 |
|---|---|---|
| Text | 2^36 - 32 bytes | 64 * (2^32 - 1) bytes |
| `aad` | 2^61 - 1 bytes | none of its own |

A context takes 2^64 - 1 messages, which is the library's limit. How many are safe under one key is another question, and
no contract answers it.

## The round trip

What is sealed to a public key opens with its secret key, and gives the same text. That is proved without a condition.
`round_trip` in the contracts of `open_base` and `open_psk` says: if `recipient` is the public key of `secret`, and `enc`,
`data` and `tag` are what sealing `text` to `recipient` gave, with the same AEAD, `info`, `aad` and PSK, then the result is
`Ok` and `data` is `text`.

`Every.base-delivers` and `Every.psk-delivers` say that sealing works too: for any two secrets in range and any text that
fits, nothing is refused on either side.

Both rest on the fact that the two sides compute the same point, which [`stack_p256dh`](../p256dh) proves from the group
law.

## Lemmas

Other crates may import these from `Rattle.stack_hpkep256.specs.Lemmas`.

| Lemma | Statement |
|---|---|
| `RoundTrip.base-open-seal`, `RoundTrip.psk-open-seal` | the round trip, for the definitions |
| `RoundTrip.decap-encap` | both sides have the same shared secret |
| `RoundTrip.setup-base-agrees`, `RoundTrip.setup-psk-agrees` | both sides have the same context |
| `RoundTrip.context-open-seal` | the same context opens what it sealed |
| `Every.base-delivers`, `Every.psk-delivers` | no refusal between two honest sides |
| `Every.open-only`, `Every.context-open-only` | what opens to a text is exactly what sealing that text gives, so no byte of the ciphertext or the tag can be another one |
| `Every.nonces-apart` | two different numbers give different nonces |
| `Closing.increment-each` | after a message the number is one more, and the AEAD, the key, the base nonce and the exporter secret stay |
| `Closing.next-nonce` | below the last number, the next message has another nonce |
| `Closing.encap-refused`, `Closing.encap-key-refused`, `Closing.decap-refused`, `Closing.decap-key-refused`, `Closing.setups-refused` | the reason when a setup is refused |
| `Closing.open-long`, `Closing.open-wrong`, `Closing.open-short` | the reason when a message is refused |
| `Every.context-spent` | at number 2^64 - 1 a context neither seals nor opens |
| `Every.pk-each`, `Every.pk-refused` | each secret in range has a public key, and no other |
| `Every.dh-length`, `Every.dh-form`, `Every.dh-curve`, `Every.dh-infinity` | the public keys that are refused |
| `Every.derive-says`, `Every.derive-gives-up` | the secret is the first candidate in range, and `Pair` means that none of the 256 is |
| `Every.psk-given`, `Every.psk-missing`, `Every.psk-verified` | both inputs of PSK mode must be there |
| `Every.suite-ids`, `Every.schedule-each`, `Every.shared-each`, `Every.encap-each`, `Every.decap-each`, `Every.setups-each`, `Every.shots-each`, `Every.aeads-each` | each step written out with the numbers and labels of the RFC |
| `Vectors` | values of appendices A.3.1, A.3.2 and A.5.1, computed by the checker. `seal-base-is` goes from the keys and the text to the first message |

## Where the RFC leaves a choice

| Matter | Here |
|---|---|
| The sequence number, section 5.2 | 64 bits, and not 96. The RFC allows a shorter one if an overflow is an error |
| The message limit | Checked before anything is encrypted, so that a refusal leaves `data` as it was |
| The entropy of the PSK, section 5.1.2 | Not checked. The RFC demands at least 32 bytes of it |
| The length of `info`, `psk`, `psk_id`, `ikm` and the exporter context, section 7.2.1 | Any. The RFC recommends at most 64 bytes, and other implementations may refuse more |
| The limits of section 7.2.1, near 2^61 bytes | Not checked. [`stack_sha256`](../sha256) says what its definition does from there on |

Not here: the modes with a sender's key (`mode_auth`, `mode_auth_psk`), other suites such as AES-256-GCM, the export-only
AEAD, and the single-shot export of section 6.2, which is a setup and then `export`.

## What the contracts do not say

- Nothing about security. That HPKE hides a text is an assumption about its parts, and about the random bytes.
- Nothing about timing. No branch, index, shift amount or division in the source of this crate depends on a secret key in
  range, a shared secret, a PSK or a text, except on whether something is refused. `derive_key_pair` takes longer if the
  first candidate is out of range. That is how the code is written. No contract states it. The [timing test](../timing/) runs
  the compiled code with six secrets, and the steps and addresses must be the same for all of them. That is a sample at one level
  of optimization, and not a proof.
  The check of the other side's public key does branch on its bytes, which are public.
- That the tag is compared before anything is decrypted. The contract says that a refused message leaves `data` as it was.
  The order is how [`stack_aesgcm`](../aesgcm) and [`stack_aead`](../aead) are written.
- Secrets stay on the stack after a call, and in a context that is dropped. Nothing erases them.
- Nothing about lost messages, messages out of order or replays. `RecipientContext` opens only the next one, and
  `open_base` opens the same message as often as you ask.

## Tests

`python3 -B hpkep256/tests/reference.py` needs no compiler. It holds a model of its own, in plain Python. It checks the
model against every value that appendices A.3.1, A.3.2, A.5.1 and A.5.2 of the RFC print: key pairs, key schedules, the
messages with sequence numbers 0, 1, 2, 4, 255 and 256, and the exported values. Then it checks that the lists in
`lemmas/Vectors.antt` are the RFC's and that `tests/src/cases.rt` is current. `--emit` prints that file.
`tests/VECTORS.txt` names the sources.

`tests/` builds `hpkep256_vectors`, which returns 0 or the number of the first failing case. It has 143 cases: the RFC's
values, messages and exports of other lengths, each byte of the tag changed, 22 lists of bytes that are no public key
(compressed, hybrid, without the byte 4, off the curve, with a coordinate of p or more), secrets out of range and at both
ends of it, a missing PSK, and messages for another `info`, mode, AEAD or secret. One case derives a key pair whose first
candidate is out of range, which happens to one `ikm` in 2^32 and in no vector of the RFC. Case 1 has a contract that names
the RFC's message, proved from `Vectors.seal-base-is`.

`tests/wrong/` is a negative control. It does not look at the length of a public key, and so takes one of 64 bytes, which no
vector would show. Its trial must fail at the postcondition. `tests/negative.sh` checks that.

No independent review.
