# Agree on a key, then send one encrypted message

Two sides know each other's public keys and nothing else. [X25519](../../x25519/) gives both the same
secret, [HKDF](../../hkdf/) turns it into a key, and [ChaCha20-Poly1305](../../aead/) seals the message.

```rattle
let (key, ok) = message_key(&my_secret, &their_public, &transcript);
if !ok { return false; }                                  // their public key is not usable
let (tag, sent) = send(&key, &nonce, &transcript, &mut message);
```

The other side calls `message_key` with its own secret and the same transcript, then `receive`.

| Function | What is proved |
|---|---|
| `message_key` | The key is HKDF of the X25519 result, with both public keys as salt and label. It refuses exactly when that result is zero. |
| `send` | The message becomes its ChaCha20 encryption, and the tag is the one RFC 8439 defines. A refused message is unchanged. |
| `receive` | If it accepts, the tag was right and the message is decrypted. If it refuses, the message is unchanged. |

`tests/` runs the whole exchange with two key pairs. Both sides must get the same key, the message must
come back, and a changed bit or a public key of zeros must be refused. That both sides always agree is
tested here and not proved, because it needs the mathematics of the curve.

**This is a demonstration and not a protocol to deploy.** Nothing here shows who owns a public key, so
someone in the middle could answer for both sides. Every message under one key needs its own nonce.
The libraries have not been audited.
