# stack_webhook

Checks the signature of a webhook, which is an HTTP request that another service sends to your server. Use it before
your program acts on the body. Three published schemes, all HMAC with SHA-256:

- [Standard Webhooks](https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md), with
  the symmetric signature `v1`
- GitHub's [`X-Hub-Signature-256`](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries)
- Stripe's [`Stripe-Signature`](https://docs.stripe.com/webhooks/signature), with the scheme `v1`

Each public function is proved against a [definition](specs/Defs.antt), for every input. Nothing allocates and
nothing can panic. Tags come from [`stack_hmac`](../hmac), and [`stack_tagcmp`](../tagcmp) compares them.

**Read this before use.**

- **The library is not audited. Do not protect real secrets with it.**
- **The proofs cover the answer, not timing or other side channels.** See [below](#what-the-branches-depend-on).
- **It does not stop replays.** A webhook that was right is right again until it is too old, and with GitHub forever.
  Remember the ids that you have handled, and refuse one that comes twice.
- **Give it the raw bytes of the body**, as they came. A body that was parsed and written again has other bytes, and
  then the right signature does not fit.
- **No theorem here is about security.** That HMAC is hard to forge is an assumption.

## Use

```rattle
use stack_webhook::{TOLERANCE, verify_github, verify_standard, verify_stripe};

// Standard Webhooks: the headers webhook-id, webhook-timestamp and webhook-signature.
let Ok(time) = verify_standard(b"whsec_...", id, timestamp, signatures, body, now, TOLERANCE) else { return false; };

// GitHub: the header X-Hub-Signature-256.
let Ok(()) = verify_github(secret, header, body) else { return false; };

// Stripe: the header Stripe-Signature.
let Ok(time) = verify_stripe(b"whsec_...", header, body, now, TOLERANCE) else { return false; };
```

`now` is the time in whole seconds since 1970, from you. `TOLERANCE` is 300 seconds, the value that the libraries of
Standard Webhooks and Stripe use. The clause `limits` of `verify_standard` and `verify_stripe` states the number.

| Function | Contract |
|---|---|
| `verify_standard(secret, id, timestamp, signatures, body, now, tolerance) -> Result<u64, Refusal>` | `Ok(time)` exactly if `specs.StandardRight` holds and `time` is the number in the timestamp. `Err(why)` only if `specs.BecauseStandard why` holds |
| `verify_github(secret, header, body) -> Result<(), Refusal>` | `Ok(())` exactly if `specs.GithubRight` holds. `Err(why)` only if `specs.BecauseGithub why` holds |
| `verify_stripe(secret, header, body, now, tolerance) -> Result<u64, Refusal>` | `Ok(time)` exactly if `specs.StripeRight` holds for some timestamp and `time` is its number. `Err(why)` only if `specs.BecauseStripe why` holds |

None of them has a `requires`. If several things are wrong, the contract says that the reason given is true, not
that it is the first one. Tell the sender only that the webhook was refused.

The standard defines SHA-256 for fewer than 2^61 bytes. From there on the contracts use the
[definition](../sha256/README.md) of `stack_sha256`, which takes the length modulo 2^64 bits.

## What makes a webhook right

Where a document leaves something open, this library takes the strict reading. These are the choices.

**The time**, for Standard Webhooks and Stripe.

- The timestamp is one or more digits and nothing else. No sign, space, fraction or exponent, no zero in front of
  other digits, and the number is below 2^64. Some libraries read `1614265330.5`, and this one refuses it.
- `now <= time + tolerance` and `time <= now + tolerance`. Both edges are in. The contract uses natural numbers, and
  the code cannot overflow. The specification does not name a number of seconds.

**Standard Webhooks.**

- The signed text is the id, a dot, the timestamp, a dot, and the body.
- The secret is `whsec_` and the Base64 text of 24 to 64 bytes, with its padding. Some libraries also take a secret
  without `whsec_` or without padding. This one answers `Secret`.
- The id is not empty and has no dot. With dots, one signature would fit several pairs of id and body.
- The header is a list with exactly one space between items. Every item is a version, a comma, and something after it.
  An empty header, a space at either end, and two spaces in a row are `Malformed`.
- One item is `v1,` and the right tag in Base64, byte for byte. So a tag without padding is not right.
- Other versions, such as `v2a`, are skipped. This library cannot check them, and a list with only those is refused.

**GitHub.**

- The header is `sha256=` and 64 hexadecimal digits in small letters, which is how GitHub writes them. Capitals are
  refused, as `Signature`. Another length or another start is `Malformed`, and so is the old header with `sha1=`.
- The secret is used as it is. An empty one is refused.
- **No time is signed**, so this function takes none. An old webhook is as right as a new one.

**Stripe.**

- The signed text is the timestamp, a dot, and the body. Stripe's page no longer says so; its libraries do.
- All bytes of the secret are the key, also `whsec_`. An empty secret is refused.
- The header is a list with commas. Exactly one field starts with `t=`. None or two is `Malformed`, where Stripe's own
  libraries take one of the two.
- One field is `v1=` and the right tag in small hexadecimal digits. All other fields have no effect, since Stripe says
  "Your integration must accept unknown entries and must not depend on a fixed entry count or order." So `v0` alone is
  never enough.
- Stripe's Python library also refuses a secret of white space alone, and a header with a field that is only `t`, as
  in `t,t=1700000000,v1=...`. Here such a secret is a key like any other, and a bare `t` is an unknown field without
  effect.

## What the branches depend on

The key and the computed tag are secret. By construction, no branch or index in the source depends on their bytes,
except for two answers that come out anyway: whether the secret is usable, and whether a signature was right. No
contract states this. [`timing/webhook`](../timing/webhook/) runs the compiled code with six secrets, compares every jump
and every memory address, and refuses a division. It is a test of one build, and no proof.

Branches do depend on these:

- the length of each argument, also of the secret and of the decoded key
- the bytes of the id, the timestamp and the header, which the sender can see
- `now` and `tolerance`

With `verify_standard`, they also depend on whether the secret starts with `whsec_` and is valid Base64. The decoded
length tells how much padding it has.

The signature is compared as text. Every part of the header is compared, also after one that was right, so the
source does not stop early at a match. Parts of another length are refused by their length. The key, the tag and the
text are not erased from memory afterwards.

## What is left to you

- Remembering ids: `webhook-id`, the `id` in the body of a Stripe event, and for GitHub `X-GitHub-Delivery`. Keep them
  for at least twice the tolerance. GitHub does not sign that header, so somebody who replays a body can change it.
- Headers that occur twice, and names of headers. You pass values.
- Any header that is not signed, such as `X-GitHub-Event`. Do not trust it more than the connection.
- Reading the body. It is signed, and it can still be broken JSON.
- During a change of secrets, a sender may sign with both. This library finds the right one in the list. If you
  have two secrets yourself, call it once for each.

## For a proof that uses this library

- `Lemmas.Rules` has `standard-once` and `stripe-once`: with ids and timestamps of the right form, the signed text
  fixes the id, the timestamp and the body. So a tag for one webhook is never, by a shifted dot, a tag for another.
- `standard-faultless`, `github-faultless` and `stripe-faultless`: no reason for a refusal fits a right webhook.
- `Lemmas.Examples` evaluates the definitions on one published signature of each scheme.
- `recent` in the [tests](tests/src/main.rt) is a small program that proves, from the contracts, that what it lets in is
  at most five minutes off and that its header has the signature of this id, timestamp and body.

## Check the examples

From the Core root, run `python3 -B webhook/tests/reference.py`. It needs no Rattle compiler. It checks the [generated
cases](tests/src/cases.rt) against a model that uses Python's `hmac`, `hashlib` and `base64`. Four cases are
published signatures, and [VECTORS.txt](tests/VECTORS.txt) has their sources and licenses. The others are our own:
every refusal, altered bodies, ids, timestamps and signatures, lists where only a later signature is right, and both
edges of the tolerance. The secrets are public, so never use them for anything else.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //webhook/tests:webhook_vectors
bash webhook/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number of the first that fails. The
[negative control](tests/wrong/src/lib.rt) lets an old webhook in. The prover has to refuse it, at the clause
`accepted` and nowhere else.
