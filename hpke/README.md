# stack_hpke

HPKE, hybrid public key encryption, as [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180) defines it. You
encrypt to somebody's public key, and only the holder of the secret key can read it. TLS Encrypted Client
Hello, MLS and Oblivious HTTP use it. Each public function is proved equal to a [definition](specs/Defs.antt)
written from the RFC, with its names and section numbers. Nothing allocates and nothing can panic.

There is one suite: DHKEM(X25519, HKDF-SHA256) `0x0020`, HKDF-SHA256 `0x0001` and ChaCha20Poly1305
`0x0003`, in base mode (`0x00`) and PSK mode (`0x01`). The parts come from [`stack_x25519`](../x25519),
[`stack_hkdf`](../hkdf), [`stack_hmac`](../hmac) and [`stack_aead`](../aead).

**Read this before use.**

- **The library makes no random bytes.** Every setup on the sender's side takes `ephemeral`: 32 fresh random
  bytes for each call, never used before or after. Using them twice for the same recipient and `info` gives
  the same key and nonces twice. That gives the texts away, and others can then make messages too. No contract
  can check this.
- **The proofs cover the output, not timing or other side channels.** The library is not audited. Do not
  protect real secrets with it.
- **The round trip is proved on one condition**: that X25519 gives both sides the same bytes.
  [The round trip](#the-round-trip) says what that means.
- **Base mode does not say who sent a message.** Anyone with the public key can send one. In PSK mode, it was
  somebody who has the PSK.
- **After a refused seal, `data` is still the plaintext.** Check the result before you send it.

## Use

```rattle
use stack_hpke::{derive_key_pair, open_base, seal_base, setup_base_r, setup_base_s};

// The recipient, once. `seed` is 32 random bytes. Publish `public`, keep `secret`.
let (secret, public) = derive_key_pair(&seed);

// One message. `data` is encrypted in place.
let Some((enc, tag)) = seal_base(&ephemeral, &public, b"my app v1", aad, data) else { return false; };
// The recipient gets enc, data and tag.
if !open_base(&enc, &secret, b"my app v1", aad, data, &tag) { return false; }

// Many messages.
let Some((enc, mut sender)) = setup_base_s(&other_ephemeral, &public, b"my app v1") else { return false; };
let Some(tag) = sender.seal(aad, first) else { return false; };     // number 0
let Some(tag) = sender.seal(aad, second) else { return false; };    // number 1

// On the other side, in the same order.
let Some(mut recipient) = setup_base_r(&enc, &secret, b"my app v1") else { return false; };
if !recipient.open(aad, first, &first_tag) { return false; }

// A secret that both sides know, from either context.
let mut key = [0u8; 32];
let done = recipient.export(b"response key", &mut key);
```

The RFC's `ct` is the encrypted text and then its 16-byte tag. Here they are two values.

| Function | Contract |
|---|---|
| `derive_key_pair(ikm) -> ([u8; 32], [u8; 32])` | The secret and the public key of `specs.DeriveKeyPair`, section 7.1.3 |
| `setup_base_s(ephemeral, recipient, info) -> Option<([u8; 32], SenderContext)>` | `Some` holds `specs.SetupBaseS`, section 5.1.1. `None` exactly if X25519 gives zero |
| `setup_base_r(enc, secret, info) -> Option<RecipientContext>` | `Some` holds `specs.SetupBaseR`. `None` exactly if X25519 gives zero |
| `setup_psk_s`, `setup_psk_r` with `psk, psk_id` at the end | The same for section 5.1.2. `None` also if `psk` or `psk_id` is empty, and only in these two cases |
| `SenderContext::seal(aad, data) -> Option<[u8; 16]>` | `Some(tag)`: `data` and `tag` are `specs.ContextSeal`, section 5.2, and the number goes up by 1. `None`: the number is 2^64 - 1 or the text is too long, and nothing changed |
| `RecipientContext::open(aad, data, tag) -> bool` | True exactly if the number is below 2^64 - 1 and `data` and `tag` open. Then `data` is the text, and the number goes up by 1. After false, `data` and the context are as they were |
| `export(exporter_context, out) -> bool`, on both | `out` is `specs.Export`, section 5.3. False, with `out` unchanged, exactly if `out` has more than 8160 bytes |
| `seal_base`, `seal_psk` | `specs.SealBase` and `specs.SealPSK`, section 6.1. `None` exactly if the setup refuses or the text is too long, and then `data` is unchanged |
| `open_base`, `open_psk` | True exactly if the setup does not refuse and the message opens. After false, `data` is unchanged |

None of them has a `requires`. A text may have up to 64 * (2^32 - 1) bytes, the limit of RFC 8439.

## The round trip

What the sender's context seals, the recipient's context opens, and gives the same text. The contract
`round_trip` of `RecipientContext::open` says so for two contexts that are equal, with no other condition
than the two limits.

The two contexts are equal if `enc` is the public key of `ephemeral`, the sender used the public key that
belongs to `secret`, and

```
X25519 secret (X25519 ephemeral basepoint) ≡ X25519 ephemeral (X25519 secret basepoint)
```

That last line is a fact about the curve. [`stack_x25519`](../x25519) is proved to compute what RFC 7748
says, and not that, so it is a premise here and not a theorem. It stands in the contracts `agrees` of
`setup_base_r` and `setup_psk_r`, and `round_trip` of `open_base` and `open_psk`. For the keys of appendix
A.2.1, the checker computes both sides, and they are equal.

Other crates can import the lemmas behind this from `Rattle.stack_hpke.specs.Lemmas.RoundTrip`:
`decap-encap`, `setup-base-agrees`, `setup-psk-agrees` and `seal-opens`.

## Where the RFC leaves a choice

| Matter | Here |
|---|---|
| The all-zero result of X25519, section 7.1.4 | Both sides refuse. The RFC demands it of the recipient |
| The size of the sequence number, section 5.2 | 64 bits, and not 96. The RFC allows a shorter one if an overflow is an error |
| The message limit | Checked before anything is encrypted, so that a refusal leaves `data` as it was |
| `psk` and `psk_id`, section 5.1 | In PSK mode both must be there. How much entropy the PSK has is not checked. The RFC demands at least 32 bytes of it, so a password will not do |
| The limits of section 7.2.1, near 2^61 bytes | Not checked. [`stack_sha256`](../sha256) says what its definition does from there on |

Not here: the modes with a sender's key (`mode_auth`, `mode_auth_psk`), other suites, the export-only AEAD,
and the single-shot export of section 6.2, which is a setup and then `export`.

## What the contracts do not say

- Nothing about security. That HPKE hides a text is an assumption about its parts, and about the random
  bytes.
- Nothing about timing. No branch, index, shift amount or division in the source depends on a secret key, a
  shared secret, a PSK or a text, except on whether something is refused. Lengths and the sequence number are
  public. That is how the code is written. No contract states it. [`timing/hpke`](../timing/hpke/) runs the
  compiled code with six secrets and compares the steps, which is a test and not a proof.
- Secrets stay on the stack after a call, and in a context that is dropped. Nothing erases them.
- Nothing about lost messages, messages out of order or replays. `RecipientContext` opens only the next one.

## Check the examples

From the Core root, run `python3 -B hpke/tests/reference.py`. It needs no Rattle compiler. It checks a Python
model against every value that appendices A.2.1 and A.2.2 of the RFC print: key pairs, key schedules, the
messages with sequence numbers 0, 1, 2, 4, 255 and 256, and the exported values. It also checks that the
[generated cases](tests/src/cases.rt) are up to date, and that the lists in
[`lemmas/Vectors.antt`](lemmas/Vectors.antt) are the RFC's.

Those lemmas compute the definitions in the checker itself. `seal-base-is` goes from the keys and the text
of appendix A.2.1 to its first ciphertext. Others cover the message with number 256, an exported value and
the recipient's setup. For PSK mode there is no such lemma, and the vectors run only as tests.

`tests/` builds `hpke_vectors`, which returns 0 or the number of the first failing case. It has the
appendix's values in both modes, messages and exports of other lengths from the model, changed messages, a
public key of zeros, a missing PSK and an export that is too long.

`tests/wrong/` is a negative control. Its sequence number leaves out the upper 32 bits, so the nonces would
start again after 2^32 messages. Its trial must fail at the postcondition, and `tests/negative.sh` checks
that.
