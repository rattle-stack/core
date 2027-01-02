<a href="https://github.com/rattle-stack"><img src=".github/brand/banner.png" width="100%" alt="RattleStack Core · Rattle libraries for binary data and vector math"></a>

[**Find a library**](https://rattle-stack.github.io/registry/#/?kind=library) · [Examples](examples/) · [Build](#build-and-check) · [Roadmap](https://github.com/rattle-stack/core/issues/9) · [Contribute](CONTRIBUTING.md)

# RattleStack Core

[![Verify libraries](https://github.com/rattle-stack/core/actions/workflows/verify.yml/badge.svg)](https://github.com/rattle-stack/core/actions/workflows/verify.yml)

[Rattle](https://github.com/anthropics/rattle) libraries for byte streams, text, encodings, checksums, cryptography, dates, bit fields and number theory. Select the targets your application needs. Each library ships with its public contracts, source and AnTT proof modules.

A proof is only as good as its contract, so we [attacked our own contracts](docs/contract-attacks/) with 171 wrong programs. The prover refused 158. The page shows the 13 that got through and what we changed. A [second round](docs/contract-attacks/round-2.md) on the newer libraries found 14 more, and keys that we should have refused.

## Pick a library

| Library | What it does | Direct dependencies |
| --- | --- | --- |
| [Binary](binary/) | Read and write 16-bit and 32-bit fields in either byte order. A short write leaves every byte untouched. | bytes |
| [Frames](frames/) | Write a length header and tell a split message from an oversized or truncated one. | binary |
| [JSON](json/) | Read JSON without copying it. It accepts exactly the texts of RFC 8259, up to 128 levels, and tells you when an object has a name twice. Fractions and exponents stay text. | None |
| [CBOR](cbor/) | A strict reader and a small writer for CBOR in the deterministic form of RFC 8949. One value has one encoding, and that is proved. The reader copies nothing and takes up to 128 levels. | None |
| [Text](text/) | Find the first delimiter inside a field, match a prefix or decode a single UTF-8 scalar. | None |
| [ASCII](ascii/) | Read digits and extend a decimal number without losing the prefix on overflow. | None |
| [Queue](queue/) | Push, peek and pop in a caller-owned ring buffer, including when the tail wraps. | None |
| [Run-length encoding](rle/) | Pack and expand repeated bytes one at a time, including runs longer than 255 bytes. | None |
| [Matrix](matrix/) | Compose 2×2 transforms, apply them to vectors, transpose and compute determinants. | linear |
| [Linear algebra](linear/) | Compute vector products, 2D lengths, squared lengths and unit directions. | math |
| [Math](math/) | Use an IEEE reciprocal square root or a two-step approximation on positive normal f32 values. | None |
| [Bytes](bytes/src/lib.rt) | Encode and decode a word as individual bytes in wire order. | None |
| [Spans](spans/src/lib.rt) | Clip and split ranges, consume exact lengths and check strided row ends. | None |
| [Numbers](numbers/) | Lemmas that other crates can import (Bezout's identity, modular inverses, lcm), and proved `gcd` and `lcm` functions. | None |
| [Inverse](inverse/) | Modular inverse for 32-bit and 64-bit numbers: correct, unique, and reported absent only when there is none. | numbers |
| [Checksum](checksum/) | Adler-32, Fletcher-16 and the Internet checksum, in one call or in pieces. | None |
| [CRC](crc/) | CRC-32 and CRC-16/CCITT-FALSE, equal to their bit-by-bit definitions. | None |
| [Hex](hex/) | Encode bytes as hex text and decode it. A failed decode leaves the output unchanged. | None |
| [Base64](base64/) | RFC 4648 Base64 with padding. Decoding rejects text that no encoder produces. | None |
| [Base32](base32/) | RFC 4648 Base32, with and without padding. The strict decoder accepts exactly what the encoder writes. A lenient one reads secrets that a person typed, with spaces, hyphens and small letters. | None |
| [Varint](varint/) | Read and write LEB128 integers of 32 and 64 bits at a cursor. | None |
| [SLIP](slip/) | Frame and unframe packets for a serial link (RFC 1055). | None |
| [Bits](bits/) | Align to a power of two, and get, set, extract or insert bit fields in a 32-bit word. | None |
| [IP addresses](ipaddr/) | Read and write IPv4 and IPv6 addresses strictly, tell whether an address is in a network such as 10.0.0.0/8, and whether it is globally reachable by the registries of IANA. For a server that must not be made to call its own network. | hex |
| [Web addresses](weburl/) | Read an absolute http or https URL into its parts, and refuse texts that the two standards for URLs read differently. For a server that fetches an address from a user, with IP addresses. | hex, ipaddr |
| [Gate for a local server](localgate/) | Decide whether a request that perhaps comes from a browser may reach a server on a person's own computer, such as an MCP server: by `Host`, `Origin` and `Sec-Fetch-Site`, against pages of other sites and DNS rebinding. This is not authentication. | None |
| [OAuth metadata for clients](mcpmeta/) | For a client of an MCP server or another OAuth resource: from the 401 answer to the right authorization server. It reads the challenge, makes the well-known URLs, and checks `resource`, `issuer`, PKCE support and the `iss` of the response. It fetches nothing. | hex, json, weburl |
| [DPoP proofs](dpop/) | For a server: check the proof in a `DPoP` header (RFC 9449), so that a stolen access token is worth nothing without the key of its client. A program that forgets to ask whether the proof was used before does not compile. | ed25519, ipaddr, json, jwk, jws, jwt, sha256, weburl |
| [Calendar](calendar/) | Leap years, month lengths, dates to day numbers and back, weekdays. | None |
| [SHA-256](sha256/) | SHA-256 of a message, whole or in pieces, proved equal to FIPS 180-4. | None |
| [SHA-512](sha512/) | SHA-512 and SHA-384 of a message, whole or in pieces, proved equal to FIPS 180-4. | None |
| [SHA-3](sha3/) | SHA3-256, SHA3-512, and SHAKE128 and SHAKE256 with output of any length, proved equal to FIPS 202. | None |
| [BLAKE2b](blake2b/) | BLAKE2b of a message, with or without a key, whole or in pieces, proved equal to RFC 7693. | None |
| [BLAKE2s](blake2s/) | BLAKE2s of a message, with or without a key, whole or in pieces, proved equal to RFC 7693. | None |
| [ChaCha20](chacha20/) | The RFC 8439 stream cipher, with a lemma that decryption gives the message back. No authentication on its own. | None |
| [Tag comparison](tagcmp/) | Compare two authentication tags without an early exit. | None |
| [SipHash](siphash/) | SipHash-2-4 and SipHash-1-3 of a message under a 128-bit key. | None |
| [HMAC](hmac/) | HMAC-SHA-256, whole or in pieces, and a check that compares whole tags. | sha256, tagcmp |
| [HKDF](hkdf/) | Derive keys with HKDF-SHA-256, extract and expand. | hmac, sha256 |
| [HMAC with SHA-512](hmac512/) | Make and check HMAC-SHA-512 and HMAC-SHA-384 tags, whole or in pieces. | sha512, tagcmp |
| [HKDF with SHA-512](hkdf512/) | Derive keys with HKDF over SHA-512 or SHA-384, extract and expand. | hmac512, sha512 |
| [Poly1305](poly1305/) | The RFC 8439 one-time authenticator, whole or in blocks. | None |
| [AEAD](aead/) | ChaCha20-Poly1305 of RFC 8439: encrypt and authenticate in place. Opening is proved to accept exactly the right tag, and to give the message back. | chacha20, poly1305, tagcmp |
| [AES-GCM](aesgcm/) | AES-256-GCM and AES-128-GCM, for a format or a partner that asks for them. The S-box is computed, not looked up in a table, so it is slower than AEAD above. Opening is proved to accept exactly the right tag, and to give the message back. | shamir, tagcmp |
| [HPKE](hpke/) | Encrypt to a public key with HPKE (RFC 9180), in base mode and PSK mode, with X25519 and ChaCha20-Poly1305. The round trip is proved on one named condition about the curve. | aead, chacha20, hkdf, hmac, poly1305, sha256, x25519 |
| [HPKE with P-256](hpkep256/) | Encrypt to a public key with HPKE (RFC 9180), in base mode and PSK mode, with the curve P-256 and AES-128-GCM or ChaCha20-Poly1305. The round trip is proved without a condition. You bring fresh random bytes for each message. | aead, aesgcm, chacha20, hkdf, hmac, hpke, p256, p256ct, p256dh, p256sign, poly1305, sha256, shamir |
| [X25519](x25519/) | Agree on a shared secret, equal to the procedure of RFC 7748 for every key. Derive keys from it with HKDF. | None |
| [Ed25519](ed25519/) | Public keys, signatures and their verification, equal to the procedure of RFC 8032 for every input. The mathematics of the curve is not part of the proof. | sha512 |
| [ECDSA P-256](p256/) | Check the signatures of ES256 tokens, most passkeys and many web certificates, equal to the procedure of FIPS 186-5 for every input. Also reads keys and DER signatures, each in one exact form. To make signatures, use `p256sign`. | numbers, sha256 |
| [ECDSA P-256 signing](p256sign/) | Make ES256 signatures and public keys, equal to FIPS 186-5 with the nonce of RFC 6979 for every input. It is proved that `p256` accepts each signature. Use a secret for nothing else. | hmac, p256, p256ct, sha256 |
| [ECDH P-256](p256dh/) | Agree on a shared secret on P-256, as JOSE, IKE and Web Push do. It is proved that both sides get the same one. Derive keys from it with HKDF. | p256, p256ct, p256sign |
| [P-256 arithmetic](p256ct/) | Multiply a point of P-256 by a secret number, for libraries that sign or agree on keys. Also has the proof that adding points is associative. | p256 |
| [ML-DSA](mldsa/) | Check post-quantum signatures of all three sizes (ML-DSA-44, 65 and 87), equal to the procedure of FIPS 204 as long as its two sampling loops end within a fixed limit. Checking only: no keys and no signing. | sha3 |
| [ML-KEM-768](mlkem/) | Agree on a shared key with the post-quantum standard FIPS 203: make keys, encapsulate and decapsulate. Use it together with X25519, as X-Wing does, and not alone. The caller brings the random bytes. | sha3, tagcmp |
| [X-Wing](xwing/) | Agree on a shared key with X25519 and ML-KEM-768 together, by version 11 of an Internet-Draft that may still change. The caller brings the random bytes. | mlkem, sha3, x25519 |
| [minisig](minisig/) | Reads minisign keys and signature files, and accepts exactly the signatures that its written definition does. Signs too, also with a key that a password protects, and checks each signature before it is returned. Commands [check](examples/minisign/) and [sign](examples/minisign_sign/) files. | base64, blake2b, ed25519, scrypt, tagcmp |
| [SSH signatures](sshsig/) | Check and make the signatures of `ssh-keygen -Y sign`, which git uses for signed commits, for `ssh-ed25519` keys. It accepts exactly the files that its written definition allows. | base64, ed25519, sha256, sha512 |
| [Signed tokens](jws/) | Make and check tokens in the compact form that JSON Web Tokens use, with HS256, Ed25519 or ES256. The function that you call picks the algorithm, never the token, and each content has one accepted text. It does not read the payload. | ed25519, hmac, p256, p256ct, p256sign, sha256 |
| [JSON Web Tokens](jwt/) | Check a token that is signed with HS256, Ed25519 or ES256: the signature, the header, and the dates, issuer and audience. It accepts a token exactly if its definition holds, and says why it refuses one. | hmac, json, jws |
| [OAuth code flow](codeflow/) | For an OAuth authorization server: check the redirect URI against those that the client registered, and check PKCE so that it cannot be skipped. It also makes the verifier and the challenge for a client. | ipaddr, jws, sha256, tagcmp, weburl |
| [JSON Web Keys](jwk/) | Find the Ed25519 or P-256 public key for a token in the key set that a login server publishes. There has to be exactly one usable key with the key id. It fetches nothing. | json, jws, jwt, p256, sha256 |
| [Passkey logins](passkey/) | Check a passkey login on the server, by the steps of Web Authentication Level 3: the signature, the challenge, the origin, the flags and the sign count. Also reads the key that a registration delivers. | ed25519, json, jws, jwt, p256, sha256 |
| [Passkey registration](enroll/) | Check the registration of a passkey on a server, by the WebAuthn standard, and get the key and the credential id to store. The attestation format is `none`. | ed25519, json, jws, jwt, p256, passkey, sha256 |
| [Passkey self attestation](attest/) | Check the registration of a passkey that signs for itself: the format `packed` without certificates. A browser can pass it on even if you ask for no attestation. | cbor, ed25519, enroll, json, jws, jwt, p256, passkey, sha256 |
| [Webhooks](webhook/) | Check that a webhook is signed with your secret before you act on it: GitHub, Stripe and Standard Webhooks. The age of a signed timestamp is checked too. | ascii, base64, hex, hmac, sha256, tagcmp |
| [HTTP signatures](httpsig/) | Check and make HTTP Message Signatures (RFC 9421) with Ed25519, so that a server knows which bot or agent a request comes from. It says which parts of the request are covered, and it is proved that no value can pass for another line of what is signed. | base64, ed25519 |
| [HTTP digests](digest/) | Check whether a body fits the header `Content-Digest` or `Repr-Digest` (RFC 9530), and write that header. Only SHA-256 and SHA-512 count, and each that is there has to fit. An HTTP signature covers the body only through this header. | base64, sha256, sha512 |
| [Web Bot Auth](botauth/) | Check which bot or agent sent a request, by its signature and the key directory that you fetched. It takes the forms of `Signature-Agent` that OpenAI, Cloudflare and Google document, and the one of the draft of October 2026. | ed25519, httpsig, json, jwk, jws, jwt, sha256 |
| [COSE](cose/) | Make and check signed messages in the form COSE_Sign1 (RFC 9052) with Ed25519 or ECDSA on P-256. For CBOR Web Tokens there is [`cwt`](cwt/). You choose the algorithm, and not the message. It takes only deterministic CBOR. | cbor, ed25519, p256, p256ct, p256sign, sha256 |
| [CBOR Web Tokens](cwt/) | Make a CWT (RFC 8392) with Ed25519 or ECDSA on P-256, and check one: the signature, the header, the dates, the issuer and the audience. What it makes is proved to be accepted. It takes only deterministic CBOR. | cbor, cose, ed25519, p256sign |
| [Web Push](webpush/) | Send an encrypted notification to a browser (RFC 8291) with the signed token that names your server (RFC 8292), and check both on the other side. It is proved that the browser gets exactly the text. You bring fresh random bytes for each message. | aesgcm, hkdf, jwt, p256dh, p256sign |
| [PASETO](paseto/) | Make and check PASETO version 4 tokens, signed with Ed25519 or encrypted with XChaCha20 and BLAKE2b. A token of one kind is never right as the other. Your program reads the claims and checks the dates. | blake2b, chacha20, ed25519, jws, tagcmp |
| [age](age/) | Reads and writes the files that age encrypts to an X25519 recipient: the keys, the header and each chunk of the payload. The caller puts the chunks together. | aead, base64, hkdf, hmac, x25519 |
| [Shamir](shamir/) | Split a secret into shares. Any k of them give it back, and fewer say nothing: for every possible secret, exactly one choice of the random bytes gives the same shares. Both are proved for every k. You bring the random bytes. | None |
| [Merkle](merkle/) | Check that an entry is in a public log, and that the log only grew (RFC 9162, as in Certificate Transparency). If a false proof were accepted, the theorem hands you two different strings with the same SHA-256. | sha256, tagcmp |
| [checkpoint](checkpoint/) | Checks an entry of a signed public log end to end: the key, the signed note, the checkpoint in it and the path to its root. Tested on a real entry of Go's checksum database, sum.golang.org. | base64, ed25519, hex, merkle, sha256 |
| [scrypt](scrypt/) | Turn a password into a key with scrypt or PBKDF2-HMAC-SHA-256, proved equal to RFC 7914 and RFC 8018. You bring the memory. scrypt is not constant time, by design. | hmac, sha256 |
| [Argon2id](argon2/) | Turn a password into a key or a password hash with Argon2id, proved equal to RFC 9106. You bring the memory. Argon2id is not constant time, by design. | blake2b |
| [Password strings](phc/) | Make and check the `$argon2id$...` string that a login server stores for a password. It accepts a password exactly if the stored tag is right for it, and refuses strings that cost more than your limits. | argon2, blake2b, tagcmp |
| [Login codes](otp/) | The codes of authenticator apps (HOTP and TOTP, RFC 4226 and RFC 6238). A code is accepted exactly when it is right for a time step in the window that is later than the last one used, so the same step never passes twice. | hmac, sha256 |
| [agepass](agepass/) | Reads and writes the headers of [age](https://age-encryption.org) files with a passphrase. What it writes is proved to open again with the same passphrase, and it finds every header that the passphrase opens. `age` does the rest of the file. | aead, age, base64, chacha20, hkdf, hmac, poly1305, scrypt, sha256 |

The cryptography libraries are proved equal to their published standards. The proofs do not cover timing, so a separate [timing test](timing/) runs the compiled code with different secrets and fails if any jump, memory address or division depends on them. The test leaves out `scrypt` and `argon2id` themselves, and `agepass` and `phc`, which call them. `scrypt` and `argon2id` read memory at places that depend on the password by design. `jwt` is left out too: it hands its key to `jws`, which the test covers for HS256, and does nothing else with it. It also leaves out `minisig`, `sshsig` and the Ed25519 half of `jws`: their signers hand the secret to `ed25519`, which the test covers, and then check their own signature in a time that depends on that signature, which is public. Nobody has audited these libraries. Do not protect real secrets with them.

## Start a project

Download [core.json](https://github.com/rattle-stack/core/releases/download/v0.26.0/core.json) from the [0.26.0 release](https://github.com/rattle-stack/core/releases/tag/v0.26.0). In a Python 3.11+ virtual environment, run these commands in the directory containing the catalog.

```sh
python3 -m pip install "rattle-init>=0.4,<1"
rattle-init packets --catalog core.json --with frames --vscode
rattle-stack lock --project packets
cd packets
rattle-stack check --dry-run
```

The new project has one direct dependency, `frames`. It brings in `binary` and `bytes`. The generated identity example checks your build setup. To try the parser, use the [frame consumer](frames/tests/src/main.rt) as a guide. With [a trusted Linux toolchain](#build-and-check), run `rattle-stack check` to fetch the pinned release and check the library.

The ZIP contains the source and proof files. A matching tarball is available for Bazel registries. The two archives use different checksums. For an existing Bazel project, [add the pin directly](#pin-core-from-github).

Commit `rattle.lock` with the Bazel files. After a successful build, commit `MODULE.bazel.lock` too. Run `rattle-stack check --locked` to detect dependency changes. The [lockfile guide](https://github.com/rattle-stack/tools/blob/main/init/CHECK.md#check-locked-dependencies) explains the scope of each check.

## Receive a message in two reads

```rust
use stack_frames::read_frame;

let (retry, size, waiting) = read_frame(&[0, 2, 65], 0, 64, false);
let (next, size, complete) = read_frame(&[0, 2, 65, 66], retry, 64, true);
```

The first call returns `(0, 2, NEED_MORE)`. Keeping the cursor at zero preserves the header while waiting for the second byte of the payload. The second call returns `(4, 2, COMPLETE)`. If the stream had ended after just the first three bytes, the result would be `TRUNCATED`. [See all six possible outcomes](frames/README.md#interpret-a-read).

## Read a packet

```rust
use stack_binary::{read_u16_be, read_u16_le};

let packet = [0xa5u8, 0x12, 0x34, 0xcd, 0xab];
let (next, id, ok) = read_u16_be(&packet, 1);       // (3, 4660, true)
let (end, count, complete) = read_u16_le(&packet, next); // (5, 43981, true)
```

A truncated word returns the original cursor, zero and `false`. A zero word can be valid, so check the flag. The [compiled example](binary/tests/src/main.rt) also covers empty slices and a cursor at `usize::MAX`.

[Read a 16-bit message type and a 32-bit sequence number](binary/README.md) in this checkout. The 32-bit readers first shipped in Core 0.2.0.

[Agree on a key and send an encrypted message](examples/sealed/) joins X25519, HKDF and ChaCha20-Poly1305 in three short proved functions.

[Check who sent a request, and its body](examples/signed_request/) joins an HTTP message signature and the digest of the body, as a server would.

[Check a signed download](examples/minisign/) with a command whose whole program is proved. It exits with 0 only if the minisign signature is right for the bytes that it read. Try it on Zig's releases.

[Sign a file](examples/minisign_sign/) for the `minisign` program, with a key that has a password or one that has none. The signature is checked before it is written, and the contract says so.

[Check an SSH signature](examples/ssh_verify/) of a file or a git commit with a command whose whole program is proved. It exits with 0 only if the signature is right for the bytes that it read, the key and the namespace.

[Check a public log](examples/log_check/) for an entry, from a proof file and the log's key, with a command whose whole program is proved. It needs no network.

[Decrypt an age file](examples/age/) with a command whose whole program is proved. It writes nothing unless every byte of the file is right.

[Encrypt an age file](examples/age_encrypt/) with its counterpart. Its contract names the exact file for the random bytes that it got, and says when the recipient can open it.

[Lock a file with a passphrase](examples/age_passphrase_encrypt/) and [open it](examples/age_passphrase_decrypt/), with two commands whose whole programs are proved. They work with `age -p` and `age -d`, at the same strength. What one locks, the other is proved to open.

[Steer with f32 vectors](examples/float_vectors/) where each contract says how every step rounds. Three wrong versions pass all the tests, and the proof refuses them.

[Retry a split frame](examples/stream/) shows how to preserve a length header when a message arrives in pieces. The example reads a real slice and handles consecutive frames, empty payloads and short reads.

## Receive compressed telemetry

A field logger sends three samples of 65 followed by two samples of 66.
The six bytes `00 04 03 41 02 42` contain a length and two runs. The
[standalone receiver](examples/compressed_receiver/) first checks the whole
payload and its expanded size. An output buffer with four slots keeps all
its previous bytes. Retry with five slots to get `41 41 41 42 42`.

The example combines two independently selectable libraries from Core
0.3.0. [Build it against the published archive](examples/compressed_receiver/README.md#try-the-public-release-in-a-separate-project)
or [inspect the failure cases](examples/compressed_receiver/tests/src/main.rt).

## Keep a decimal length on overflow

An incoming length has reached `429496729`. Appending the digit 5 gives the largest unsigned 32-bit number. Appending 6 would exceed it. The [ASCII library](ascii/) preserves the previous value so the caller can report the bad field.

```rust
use stack_ascii::push_decimal_u32;

let (limit, ok) = push_decimal_u32(429496729, 53);  // (4294967295, true)
let (kept, valid) = push_decimal_u32(429496729, 54); // (429496729, false)
```

## Normalize a direction

```rust
use stack_linear::normalize2_f32;

let direction = normalize2_f32((3.0, 4.0)); // approximately (0.6, 0.8)
```

Normalization widens its intermediates to binary64 so even extreme finite binary32 inputs work. A zero or nonfinite input gives a zero vector. See the [operation and error checks](linear/README.md).

[The frame example](examples/frame/src/lib.rt) combines bytes and spans. The [round-trip example](examples/roundtrip/src/lib.rt) needs only bytes. The earlier [cursor example](examples/cursor/src/lib.rt) assumes the caller already fetched the bytes. Use `stack_binary` to read the buffer itself.

## Try inverse square root

```rust
use stack_math::{rsqrt_f32, rsqrt_f64, rsqrt_approx_f32};
```

For example, `rsqrt_f32(4.0)` returns 0.5. The reference operation rounds the square root and then the reciprocal. The approximation uses a bit estimate followed by two Newton updates on positive normal inputs. [Read the edge-case policy, accuracy evidence and proof limits](math/README.md).

## Use just one library

With adjacent checkouts named `core` and `my_app`, declare this in `my_app/MODULE.bazel`:

```python
module(name = "my_app")

bazel_dep(name = "rattle")
bazel_dep(name = "rattlestack_core")
local_path_override(module_name = "rattlestack_core", path = "../core")
```

Then in the consuming package's `BUILD.bazel`:

```python
load("@rattle//bazel:rules.bzl", "rattle_library")

rattle_library(
    name = "my_app",
    deps = ["@rattlestack_core//bytes:stack_bytes"],
)
```

Now `src/lib.rt` can import `use stack_bytes::read_be;`. A module checkout contains all the source, but the dependency graph of this target excludes `stack_spans`. These packages currently share the repository revision. The [standalone example](examples/standalone/) demonstrates this layout.

### Pin Core from GitHub

Core is distributed as a [versioned source archive](https://github.com/rattle-stack/core/releases/tag/v0.26.0). Add the pin to the **root application’s** `MODULE.bazel`. Bazel ignores overrides in transitive modules.

```python
module(name = "consumer")

bazel_dep(name = "rattle")
bazel_dep(name = "rattlestack_core", version = "0.26.0")
archive_override(
    module_name = "rattlestack_core",
    urls = ["https://github.com/rattle-stack/core/releases/download/v0.26.0/rattlestack-core-0.26.0.zip"],
    sha256 = "52ae4cf58059af05ae01309cd6bada5796ff25cbf55d0fbdedf6a645a14b79f4",
    strip_prefix = "rattlestack-core-0.26.0",
)
```

Use `@rattlestack_core//binary:stack_binary` to depend on the readers or `@rattlestack_core//linear:stack_linear` for vectors. The ZIP contains every crate but only selected targets and their dependencies enter the build. The [machine-readable catalog](https://github.com/rattle-stack/core/releases/download/v0.26.0/core.json) records targets, dependencies and source digests. Use the named ZIP rather than the automatic GitHub repository archives. Their contents and checksums differ.

To compare the release catalog with an existing generated project, download [core.json](https://github.com/rattle-stack/core/releases/download/v0.26.0/core.json) alongside `packets/`. Run these commands from the directory containing both.

```sh
rattle-add --catalog core.json --print binary
rattle-lock --project packets --check --catalog core.json
```

These commands inspect local data. Run the compiler for a proof verdict. The same tools work with [independently published modules](https://github.com/rattle-stack/tools/blob/main/init/PACKAGES.md).

To inspect a consumer named `consumer`, run:

```sh
bazel query --override_module="rattle=$RATTLE_HOME/rattle" --noimplicit_deps 'deps(//:consumer)'
bazel build --override_module="rattle=$RATTLE_HOME/rattle" //:consumer
```

The standalone [BUILD.bazel](examples/standalone/BUILD.bazel), [consumer code](examples/standalone/src/lib.rt) and [proof configuration](examples/standalone/proofs/Lib.antt) form a minimal example. Copy them into an empty project alongside the module file above.

## Use it with Open Rattle

The libraries are packaged for [Open Rattle](https://github.com/openrattleorg/rattle), the community fork, as one package named `rattlestack`. Open Rattle asks that a package's crates carry its name, so `stack_frames` is `rattlestack_frames` there. The contracts and proofs are the same files.

List the package in your program's `Rattle.json`:

```json
{
  "packages": {
    "rattlestack": {
      "version": "0.26.0",
      "url": "https://github.com/rattle-stack/core/releases/download/v0.26.0/rattlestack-0.26.0.zip",
      "sha256": "88116ac0e8215135f408e51793a1b739eb725600c0feb782ddc536991ce18dff"
    }
  }
}
```

Name it in `MODULE.bazel`, then depend on the crates you need:

```python
crates = use_extension("@rattle//bazel:crates.bzl", "crates")
crates.from_file(file = "//:Rattle.json")
use_repo(crates, "rattlestack")
```

```python
rattle_binary(
    name = "receiver",
    deps = ["@rattlestack//rattlestack_frames"],
)
```

Building your program proves the libraries it uses again, from the archive. The [Open Rattle package](https://github.com/rattle-stack/core/actions/workflows/openrattle.yml) workflow builds that archive, runs Open Rattle's index rules on it, proves every crate with the compiler that Open Rattle pins for its own tests, and runs each library's test program built against them.

## What the contracts promise

The byte-order API takes two `u8` values and returns a `u16`, or takes a word and returns the two encoded bytes. For example, `read_be(0x12, 0x34)` yields 4660. The round-trip consumer asks Rattle to prove both decoding-after-encoding identities for every word.

The span API uses half-open intervals and `u32` offsets. Choose the function that matches the handling of a short buffer.

| Call | Result | Meaning |
| --- | --- | --- |
| `clipped_end(6, 5, 10)` | `10` | The exclusive end stops at capacity |
| `take_exact(6, 5, 10)` | `(6, 0)` | A short read leaves the cursor unchanged |
| `take_exact(6, 4, 10)` | `(10, 4)` | An exact fit consumes the last four bytes |
| `split_lengths(6, 10, 5)` | `(4, 0)` | A long prefix consumes the entire span |

To distinguish a successful request for zero from a short read, compare the consumed count with the requested count.

## Build and check

Use the pinned development container on x86-64 Linux with AVX2 and at least 16 GiB of memory, or set `RATTLE_HOME` to the directory containing a built `rattle/MODULE.bazel`. The workflow uses a checksum-pinned community distribution of Anthropic’s research preview.

```sh
bash verify.sh
bash math/tests/negative.sh
bash examples/cursor/negative.sh
bash binary/tests/negative.sh
bash ascii/tests/negative.sh
bash text/tests/negative.sh
bash queue/tests/negative.sh
bash matrix/tests/negative.sh
bash frames/tests/negative.sh
bash rle/tests/negative.sh
bash linear/tests/negative.sh
bash examples/stream/negative.sh
bash examples/compressed_receiver/negative.sh
bash examples/standalone/check.sh
bash examples/standalone/negative.sh
```

The [Linux suite](https://github.com/rattle-stack/core/actions/workflows/verify.yml) checks every library and runs their consumers. Each negative control introduces a specific mistake, such as overwriting half a packet, accepting a surrogate or multiplying matrices in the wrong order. The test requires the intended proof diagnostic. A setup error cannot count as a successful control.

To reproduce the source release with Python 3.11+, run `python3 ci/package.py /path/to/new-directory`. The packer refuses existing destinations. `python3 ci/check_archive.py` uses Linux and Bazel to build a fresh consumer from the packaged ZIP, check every dependency closure, reject the wrong wire order and repeat a locked build through a scratch Bazel registry. Successful [verification runs](https://github.com/rattle-stack/core/actions/workflows/verify.yml) retain both archives, the catalog and their checksums as the **rattlestack-core-source** artifact.

For incremental checks of the libraries and example targets, run `bash verify.sh --trial`. Set `RATTLE_JOBS=1` to reduce the number of concurrent Bazel actions. The proof checker can still use multiple threads and requires substantial RAM.

For fast feedback on one crate, run:

```sh
bazel run --override_module="rattle=$RATTLE_HOME/rattle" //bytes:stack_bytes.dev
```

An incremental trial checks local goals. Complete builds also check dependencies. See [Rattle's trust model](https://github.com/anthropics/rattle#security-considerations). Use the preview only for reviewed research code.

## License

RattleStack Core is available under the [Apache License 2.0](LICENSE).
See [NOTICE](NOTICE) for attribution. The compiler and container image are separate dependencies.
