# Check who sent a request, and its body

An [HTTP message signature](../../httpsig/) covers parts of a request, and the body is not one of them. What it can cover
is the field `Content-Digest`, and somebody has to compare that field with the body. This program does both, as a
server would.

```rattle
if !admits(&key, &request, now) { return false; }
```

| What is proved if `admits` says true | Clause |
|---|---|
| The signature is right for this key and for the method, the host, the path, the query, `content-type` and `content-digest` | `signed` |
| It covers all six of them | `covered` |
| It is at most 300 seconds old, not from the future and not after its `expires`, with 5 seconds for clocks that differ | `recent` |
| That same field fits the body, by the [definition](../../digest/specs/Defs.antt) of `stack_digest` | `fits` |

The signature is checked first, so a stranger with no signed request cannot make the server hash a long body. Someone who
has copied one can, until it is too old: the signature is still right, and the body is hashed before it is refused. So limit
its length.

`main` signs a request and tries it. Then it has to be refused with another body, with another body and a new digest, with a
signature that does not cover the digest, for another path, too late, and with another `content-type`. The exit code is the
number of the first case that goes wrong, and zero if none does.

On a [Linux proof host](../../README.md#build-and-check):

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //examples/signed_request
```

**This is a demonstration.** It does not read HTTP, find keys or remember requests, so the same request passes again for
about five minutes. The secret key in it is public. The libraries have not been audited.

- `authority` has to be a name of your own site, and not just what the `Host` header says. Otherwise another site can send on a
  request that was signed for it.
- It does not look at the scheme, and not at `keyid`, `tag` and `nonce`. A signature that the same key made for another purpose
  passes if it covers the same six parts.
- A request with no body has no `content-type`, so it needs a list without it.
- If a request has a `content-encoding`, let the signature cover that too, and refuse one where it is not covered. A digest covers
  bytes and not what they mean.
- A request whose signature base is longer than 2048 bytes is refused, such as one with a long query.
