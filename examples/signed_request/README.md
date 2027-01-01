# Check who sent a request, and its body

An [HTTP message signature](../../httpsig/) covers parts of a request, and the body is not one of them. What it can cover
is the field `Content-Digest`, and somebody has to compare that field with the body. This program does both, as a
server would.

```rattle
if !admits(&key, &request, now) { return false; }
```

| What is proved if `admits` says true | Clause |
|---|---|
| The signature is right for this key and for the method, the host, the path, the query and `content-digest` | `signed` |
| It covers `content-digest` | `covered` |
| That same field fits the body, by the [definition](../../digest/specs/Defs.antt) of `stack_digest` | `fits` |

The signature is checked first, so nobody without the key can make the server hash a long body.

`main` signs a request and tries it. Then it has to be refused with another body, with another body and a new digest, with a
signature that does not cover the field, for another path, and too late. The exit code is the number of the first case
that goes wrong, and zero if none does.

On a [Linux proof host](../../README.md#build-and-check):

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //examples/signed_request
```

**This is a demonstration.** It does not read HTTP, find keys or remember requests, so the same request passes again for
about five minutes. The secret key in it is public. The libraries have not been audited.
