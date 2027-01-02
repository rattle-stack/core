# stack_sshsig

Checks and makes SSH signatures, the format of `ssh-keygen -Y sign` and `ssh-keygen -Y verify`, which git uses
for signed commits. Only for keys of the type `ssh-ed25519`. Each public function is proved against a
[definition](specs/Defs.antt) written from OpenSSH's
[PROTOCOL.sshsig](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.sshsig), RFC 8709 and RFC
4251, for every input. Nothing allocates and nothing can panic. Ed25519 comes from
[`stack_ed25519`](../ed25519), Base64 from [`stack_base64`](../base64), and the hashes from
[`stack_sha512`](../sha512) and [`stack_sha256`](../sha256).

**Read this before use.**

- **The library is not audited.** Do not protect real secrets with it.
- **The proofs cover the output and not the timing** or other side channels. What checks a signature handles
  nothing secret, and its time depends on all of it. The signer hands the seed to Ed25519 and uses it for nothing
  else. Then it checks its own signature, in a time that depends on the signature, which is public.
- **Nothing erases the seed from memory.**
- **"Right" means that the written definition of Ed25519 verification holds.** No theorem here says that
  signatures are hard to forge or that two messages with the same hash are hard to find. Nothing proves that the
  Ed25519 formulas are the group law of the curve.
- **Nothing shows whose key it is.** Get the public key from a place you trust.
- **Ed25519 keys of small order are not refused**, neither by `parse_public_key` nor when a signature is checked. `ssh-keygen` 10.3 accepts them too.
  Anyone can sign any message for such a key. If you take keys from people you do not know, refuse a key for which `stack_ed25519::has_small_order` is true.

Not here: OpenSSH's private key files, `allowed_signers` files, certificates, security keys (`sk-` types), RSA,
ECDSA, and git objects themselves.

## Use

```rattle
use stack_sshsig::{parse_public_key, sign, verify};

let Some(key) = parse_public_key(b"ssh-ed25519 AAAAC3Nz... someone@example.com\n") else { return false; };
let right = verify(&key, b"file", message, signature_file);

let mut out = [0u8; 635];
let Some(size) = sign(&seed, b"file", message, &mut out) else { return false; };
// The first `size` bytes of `out` are the file.
```

The namespace says what the signature is for. `ssh-keygen` takes any that is not empty. Git uses `git`, and for a
commit the message is the commit object without its `gpgsig` header. Always give the namespace that you expect.

For a large message, hash it in pieces with `Sha512` or `Sha256` and call `verify_sha512`, `verify_sha256` or
`sign_sha512`.

| Function | Contract |
|---|---|
| `parse_public_key(line: &[u8]) -> Option<[u8; 32]>` | `Some(key)` only if `specs.IsPublicKey line key`. `None` only if that holds for no key |
| `verify(key: &[u8; 32], namespace: &[u8], message: &[u8], file: &[u8]) -> bool` | True exactly if `specs.Verifies key namespace message file` |
| `verify_sha512(key, namespace, digest: &[u8; 64], file) -> bool` | True exactly if `specs.Accepted key namespace "sha512" digest file` |
| `verify_sha256(key, namespace, digest: &[u8; 32], file) -> bool` | The same for `"sha256"` |
| `sign(seed: &[u8; 32], namespace, message, out: &mut [u8; 635]) -> Option<usize>` | `Some(size)` only if the first `size` bytes of `out` are a text with `specs.Signs seed namespace (sha512 message) text`. `None` only if that holds for no text, and then `out` is unchanged |
| `sign_sha512(seed, namespace, digest: &[u8; 64], out) -> Option<usize>` | The same for a hash |

None of them has a `requires`. `specs.Accepted` says that there are 64 bytes, the signature, with these
properties:

1. The namespace has 1 to 256 bytes.
2. The file is the armor of exactly one blob: version 1, this key, this namespace, an empty reserved field, this
   hash algorithm and the signature, with nothing after it.
3. The signature is right for the key and the signed data: `SSHSIG`, the namespace, the empty reserved field, the
   hash algorithm and the digest.

`specs.Verifies` is `Accepted` for SHA-512 and the SHA-512 hash of the message, or for SHA-256 and that hash.

## Signing

`specs.Signs` says two things of the text. It is exactly the file that the format gives for this seed, namespace
and hash, in lines of 70 characters as `ssh-keygen` writes them. And `specs.Accepted` holds for it and the public
key of the seed, so `verify` accepts it (`signed_verifies` in [`lemmas/Signing.antt`](lemmas/Signing.antt)).

The second would follow from the mathematics of the curve, which is not proved here. Instead the signer checks
its own signature, and returns `None` if it is wrong. So the contract needs no assumption, and a fault in the
computer while it signs does not get out as a wrong signature. Checking costs a second pass over the curve.

The other reason for `None` is a namespace that is empty or longer than 256 bytes. The signer always uses SHA-512.

## What is accepted

`ssh-keygen` here is OpenSSH 10.3. Every line of the two tables was tested with it, and
[`reference.py`](tests/reference.py) fails if a difference is not in its lists.

| Signature file | This library | `ssh-keygen` |
|---|---|---|
| LF or CRLF after the header and the footer. No line end after the footer | Accepted | Accepted |
| Lines of any length, empty lines, spaces, tabs and other white space in the Base64 | Accepted | Accepted |
| Anything before the header, or a space after it | Refused | Refused |
| A footer that does not start a line | Refused | Refused |
| Base64 without padding, or with an unused bit set | Refused | Refused |
| Anything else after the footer: text, an empty line, a lone CR, a second signature | Refused | Ignored |
| A NUL between the Base64 and the footer | Refused | Ignored |
| Version 2 or higher | Refused | Refused |
| Version 0 | Refused | Accepted |
| A reserved field that is not empty and not signed | Refused. The document says that it should be ignored | Ignored |
| A reserved field that is not empty and is signed | Refused | Refused |
| A NUL at the end of the namespace or of the hash algorithm in the blob | Refused | Ignored |
| A namespace longer than 256 bytes | Refused | Accepted |
| The empty namespace | Refused | Refused |
| A number S in the signature that is not below the order of the group | Refused, as RFC 8032 says | Accepted. OpenSSH's later source refuses it |
| A point of small order added to R, which only the signer can do | Accepted. The RFC's equation with the factor 8 allows it | Refused |

The last line is the one case found where this library accepts more. It changes nothing for what an honest signer
makes. The [Ed25519 library](../ed25519/README.md) has the details.

The namespace is a list of bytes here and a C string there. So only this library can be asked for a namespace
with a NUL in it.

| Public key line | This library | `ssh-keygen` |
|---|---|---|
| `ssh-ed25519 BASE64`, alone or with a space and any comment, and LF or nothing at the end | Accepted | Accepted |
| CRLF after a comment | Accepted. The CR is part of the comment | Accepted |
| CRLF without a comment | Refused | Accepted |
| A tab, two spaces after the type, or a space before it | Refused | Accepted |
| A second line | Refused | The first key is used |
| Options before the type, as in `authorized_keys` | Refused | Refused |
| Another type before the Base64 of an Ed25519 key, or Base64 that is not exactly such a key | Refused | Refused |

## For a proof that uses this library

In `Rattle.stack_sshsig.specs.Lemmas`:

- `Armor.content_unique`: a file stands for at most one blob. `Armor.text_armored`: what the signer writes stands
  for its blob.
- `Blobs.signature_unique`: for a key, a namespace and a hash algorithm, a blob holds at most one signature.
- `PublicKeys.key_unique`: a line stands for at most one key.
- `Signing.signed_verifies`: what `sign` makes, `verify` accepts.
- `Examples`: the definitions hold for a file by `ssh-keygen` and a commit signature by git. The checker computes
  them, but not the Ed25519 equation.

## Check the examples

From the Core root, run `python3 -B sshsig/tests/reference.py`. It needs no Rattle compiler, no network and no
`ssh-keygen`. It checks the [generated cases](tests/src/cases.rt) and `lemmas/Examples.antt` against a model in
Python that uses `base64`, `hashlib` and the Ed25519 model of
[`ed25519/tests`](../ed25519/tests/reference.py). The inputs are:

- [`openssh.json`](tests/vectors/openssh.json): six files that `ssh-keygen` wrote, a commit that git signed, and
  whether `ssh-keygen` accepted each of 61 signature files and 22 key lines. [`record.py`](tests/record.py) made
  it with the real programs, in a temporary folder. The signer's model gives the same bytes as `ssh-keygen` for
  all six files and the commit.
- Files made with two throwaway test keys. Their seeds are in `reference.py`, so never use them for anything else.

The example that is printed in PROTOCOL.sshsig has no hash algorithm in its blob, so it does not fit the format
that the same document describes. Both `ssh-keygen` and this library refuse it.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //sshsig/tests:sshsig_vectors
bash sshsig/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number of the first that fails. The negative
control is a verifier that also takes signatures for another namespace. The prover has to refuse it, at the clause
`namespace` and nowhere else.
