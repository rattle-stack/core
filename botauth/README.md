# stack_botauth

The check that a server makes for Web Bot Auth: which bot or agent sent this request? It looks at the tag, the times, the
key, what the signature covers and the header `Signature-Agent`, and says whose request it is, or why it is refused.

It follows **draft-ietf-webbotauth-httpsig-protocol-01 of 29 October 2026**, with Ed25519, and takes the two older forms of
`Signature-Agent` that bots send today. These are drafts, and drafts change. [Below](#what-would-change-with-the-draft) is what
would change here.

## Who sends what

This is what the public pages said on 2 January 2027.

| Form | `Signature-Agent` | Where the keys are | Who |
|---|---|---|---|
| `Single` | `"https://bot.example"` | `https://bot.example/.well-known/http-message-signatures-directory` | [OpenAI](https://developers.openai.com/commerce/agent-access) sends `"https://chatgpt.com"`. [Cloudflare](https://developers.cloudflare.com/bots/reference/bot-verification/web-bot-auth/) takes only this form, so bots that want to pass there send it |
| `Origin` | `sig1="https://bot.example"` | the same place | [Google](https://developers.google.com/crawling/docs/crawlers-fetchers/web-bot-auth) sends `g="https://agent.bot.goog"`, for some of its requests |
| `Direct` | `sig1="https://bot.example/keys.json"` | at that address | The draft of October 2026. We found no published page of a bot that sends it |

You say which forms you take, and the result says which one it was. The header and the label decide
the form, and for one label there is never more than one.

Each public function is proved against a [definition](specs/Defs.antt), for every input. None has a `requires`. Nothing
allocates and nothing can panic. Signatures are checked by [`stack_httpsig`](../httpsig), and keys are read by
[`stack_jwk`](../jwk).

**Read this before use.**

- **The library is not audited. Do not protect real secrets with it.**
- **The proofs cover the output, not timing or other side channels.**
- **You fetch the key directory, and you say where it came from.** `Directory { host, path, keys }` means "these keys came from
  this place". The library cannot see whether that is true. If you copy the place from the request and put keys from
  somewhere else next to it, any bot passes as any other.
- **A stranger chose the place in `Signature-Agent`.** Before you fetch it, read [this](#the-address-of-a-stranger).
- **It does not stop replays.** Web Bot Auth asks only for the host and the agent to be covered. Then a copied signature is good
  for every method and path of your host, until it is too old. Mark `"@method"`, `"@path"` and `"@query"` as required if you
  can, keep `max_age` small, and remember nonces. A nonce may be missing: then `visitor.parameters.nonce` is `None`, and you can
  refuse the request. Remember it with `host` and `path` for `max_age`, twice `tolerance` and one second. Do not use the label or the text
  of the headers for this. With one string for all signatures, anybody can rename the label, and the signature stays right.
- **Give your own host name as the value of `"@authority"`, and not the `Host` header of the request.** Every site that a bot
  visits gets a signature for that site. If the value comes from the request, such a site can send the bot's headers on to you with
  its own name in `Host`, and it passes as the bot. If you have several names, look the header up in your list first.
- **The body is not signed.** Someone who has a copy of a signed POST can send it with another body. If you use the body, require
  `"content-digest"`, and compare it with the body by [`stack_digest`](../digest).
- **It says who sent a request, and not whether they are welcome.** Anybody can make a key and a directory.
- **No theorem here is about forgery by someone without the key.** That Ed25519 resists this is an assumption.

## Use

```rattle
use stack_botauth::{Directory, Forms, check, claim};
use stack_httpsig::Component;

// 1. What does the request say? No signature is checked here.
let forms = Forms { single: true, origin: true, direct: true };
let Ok(said) = claim(&forms, b"sig1", signature_agent, signature_input) else { return false; };

// 2. Your part: get the key set from "https://", then `said.host`, then `said.path`, out of your cache or from the network.
//    `host` and `path` are what you asked for, and `keys` is what came back from there.
let directory = Directory { host, path, keys };

// 3. The values of this request, as your program will use them, and what you insist on.
let components = [
    Component { identifier: b"\"@method\"", value: request_method, required: true },
    // Your own name, and never the Host header.
    Component { identifier: b"\"@authority\"", value: b"shop.example", required: true },
    Component { identifier: b"\"@path\"", value: request_path, required: true },
    Component { identifier: b"\"@query\"", value: request_query, required: false },
    said.agent,
];
let mut work = [0u8; 2048];
let mut covered = [false; 5];
let Ok(visitor) = check(&directory, &forms, b"sig1", signature_agent, signature_input, signature, &components, now, 300, 5,
    &mut work, &mut covered) else { return false; };
// The agent is `visitor.host` with `visitor.path`. Its nonce is in `visitor.parameters`.
// A query that nobody signed is not theirs. `?` alone is the empty query.
if !covered[3] && request_query.len() > 1 { return false; }
```

Give the query with its question mark, and `?` if there is none, as RFC 9421 says. The label `sig1` is only an example: Google
sends `g`. [Below](#what-is-left-to-you) is how to try the labels. 2048 bytes of `work` are too few for a long path or query, and then the
answer is `Room`.

Requests from chatgpt.com that were published in 2025 cover the host, the method, the path and the agent, and not the query. So
the example asks for the query, but does not insist on it. Many bots sign only what the draft asks for: the host and the
agent. To let them in, put `required: false` for the method and the path too, and look at `covered` before you rely on one.

| Function | Contract |
|---|---|
| `claim(forms, label, signature_agent, signature_input) -> Result<Claim, Refusal>` | `Ok(claim)` exactly if `specs.Claims` holds: the request has all that the draft asks for before there is a key, in a form that you take. `claim` has the form, the host and the path of the directory, the `keyid`, and the component to put into your list. `Err(why)` only if `specs.BecauseClaim why` holds. **No signature was checked** |
| `check(directory, forms, label, signature_agent, signature_input, signature, components, now, max_age, tolerance, work, covered) -> Result<Visitor, Refusal>` | `Ok(visitor)` only if the signature is right for a key of `directory.keys` whose thumbprint is the `keyid`, covers the component of `Signature-Agent` for this form, and the value of that component is an address in quotes that names `directory.host` and `directory.path` (the clause `agent`). The whole of it is `specs.Accepted`. If that holds and the buffers are long enough, the result is `Ok`. `covered` says for each component whether the signature covers it. `Err(why)` only if `specs.Because why` holds, and then `covered` has only `false` |

`now`, `max_age` and `tolerance` are seconds. `work` and `covered` are as for `stack_httpsig::verify`. If several things are
wrong, the contract says that the reason given is true, and not that it is the first one.

`one-address` in [`Lemmas.Borders`](lemmas/Borders.antt) says what the place is for: a request that is accepted for two
directories is accepted for two at the same host and path, whatever forms you take.

## The older forms

- **What to fetch.** In the forms `Single` and `Origin` the address names a host, and the directory is at
  `/.well-known/http-message-signatures-directory` on it. You do not have to build that: `host` and `path` of the claim are what to
  fetch, in every form.
- **A slash at the end** changes nothing. `"https://bot.example"` and `"https://bot.example/"` name the same place.
- **A path in the single string is refused**, as `Address`, also if it is the fixed path itself. The older drafts let it mean
  a file or a host with something after it, and the library does not guess.
- **A member with a path is `Direct`, and one without a path is `Origin`.** Here the library leaves the letter of the draft, which
  would fetch `https://agent.bot.goog` itself. Google says to fetch the fixed path, and the draft's own example in appendix
  E.2 has its directory there too. A bot that has its keys at the root of a host, and nowhere else, is refused.
- **An agent that moves from a host to `https://bot.example/.well-known/http-message-signatures-directory` stays the same agent**,
  with the same `host` and `path`.
- **One string is for all signatures of a request.** That does not let one bot use the string of another. Whoever
  signs under any label has to have a key in the directory of that string, and has to cover the string. If a proxy
  adds only a signature of its own, that one is refused, and the one of the bot still passes under its label. If the proxy adds a
  member to a header that is one string, the header is neither form, and the bot is refused too, as `Member`.
- Two strings in one header, or a string next to a member, are refused. Nobody could say which is for whom.
- **No other rule is looser for the older forms.** The drafts of 2025 already demanded `created`, `expires`, the tag, a `keyid` that is
  the thumbprint of the key, and a signature over the host and the header. `nonce` was a SHOULD, and `alg` was in no
  rule. So both may be missing in every form, and if `alg` is there it has to be `ed25519`.

The sources are draft-meunier-http-message-signatures-directory-03 of 5 September 2025 and
draft-meunier-web-bot-auth-architecture-02 of 19 June 2025 for the string, which Cloudflare names, and the versions 05 of both, of
2 March 2026, for the member. The draft of October 2026 says that a server may take the string.

## The address of a stranger

Anybody can send a request with any address. So before the check has passed:

- **Do not take the address for the sender.** No limit, no ban and no log entry for that agent: the sender may be somebody
  else who wants to harm it.
- **Do not let it reach your own network.** Refuse addresses that resolve to private, loopback and link-local ranges, and check
  the one that you connect to. This library does not look at what a host name means: `https://localhost/` and `https://10.0.0.1/`
  pass `claim`. So do `https://2130706433/`, `https://127.1/` and `https://0x7f000001/`, which many programs read as 127.0.0.1.
- **Names that only look like another pass too**, such as `https://famous.example.evil.example`, and punycode such as
  `https://xn--fmous-3ve.example`. Show the host as it is, and do not turn it into other letters.
- **`claim` says nothing about time.** A request from years ago passes it, also with a signature of zeros. Read `created` and
  `expires` with `stack_httpsig::read` before you fetch, and refuse what is too old.
- **Do not follow redirects,** and take only an answer with status 200. The draft demands both.
- **Limit the fetch:** its time, the bytes after decompression, the number of keys, and how many fetches one sender can cause.
  A cache of failures for a few minutes helps. Without these limits, a stranger can use your server to send requests to others.
- **Do not fetch for every address.** You may have a list of agents that you know, and refuse the others before a fetch.
- Send no cookies and no credentials with the fetch, and do not show the answer to the sender.
- The address is text from outside. Escape it in logs and pages.

After the check has passed:

- Compare host and path, not the host alone. TLS says who runs the host and not who wrote the path.
  `https://famous.example/~somebody/keys` is not `famous.example`, unless you know who may publish there. Only the path
  `/.well-known/http-message-signatures-directory` speaks for the host.
- Use host and path together as the name of the agent in your tables. They are the same for every spelling and form.

## The directory

- `host` and `path` have to be those of the claim, byte for byte. Otherwise the result is `Elsewhere`.
- The key is the first usable Ed25519 key whose thumbprint (RFC 7638) is the `keyid`. The library computes the
  thumbprint and **never looks at `kid`**. Elements that are no such key are passed over. `stack_jwk` says what is usable.
- It does not read `nbf` and `exp` of a key. The draft has them in an example and gives no rule for them.
- **Use only what you fetched from that place yourself.** A list of keys that somebody else collected proves nothing about the
  place, unless it has the signature of the directory itself. The library does not check those.
- **Do not keep a copy for ever.** An agent takes a stolen key out of its directory, and that reaches you only when you fetch
  again. A request with the old key never gives `NoKey` while you have the old copy. So follow `Cache-Control`, with a limit of your
  own such as a day, and replace the whole copy. If you get `NoKey` and your copy is old, fetch at once. A fetch that failed
  does not replace a copy, and does not make it last longer.
- **Look up the keys by host and path, and never by `keyid`.** A table of all keys that you know lets each of them pass as the others.
- Take the answer only with the media type `application/http-message-signatures-directory+json`, which the draft demands. A file
  that a stranger uploaded to the host seldom has it.
- Refuse the published test key, whose thumbprint is `poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U`. Everybody has its
  secret half. The library lets it in, because the published examples need it.

## Where this is stricter than the drafts

- **Ed25519 only.** A request with RSA is refused. Cloudflare takes only Ed25519 too.
- **The address has to be in the normal form of RFC 3986:** small letters in the host, no port 443 and none above 65535, no segment that is `.` or `..`.
  It may have no percent sign, no name of a user, no fragment and no IPv6 address. Only `https` is taken. The older drafts
  had `http` and `data` too.
- **The address may have no query.** The draft drops the query from the name of the agent and keeps it in the fetch. So
  strangers could ask for the same directory in endless ways.
- **The member has to have the label of the signature.** The drafts 04 and 05 of October 2025 and March 2026 only recommended that,
  and an example in 05 has the label `sig2` with the member `agent2`. The draft of October 2026 demands it.
- **A request without `Signature-Agent` is refused** as `Member`. The older drafts allowed it. If you know the key already, use
  `stack_httpsig::verify` for such a request.
- A label that occurs twice in `Signature-Agent`, a backslash or a byte that is not ASCII is refused, as `stack_httpsig`
  does for `Signature-Input`.
- All that `stack_httpsig` is strict about.

The draft recommends that `expires` is at most 24 hours after `created`. Here `max_age` limits that, and you choose it.

## What is left to you

- All that [`stack_httpsig`](../httpsig) leaves to you, above all the right values for the components. `"@authority"` has to be
  a name of your own site.
- Which label to check. `stack_httpsig::label_at` lists them. A request can have signatures that are not for Web Bot Auth, or
  several that are. So if one is refused, try the next, and **stop after a few, such as 4**.
- The length of the headers and of the directory. Limit them.
- What to do with a request that is refused. The draft tells a signature that is wrong from one that could not be checked, as
  after a failed fetch. Neither says that the sender is a bad bot, and neither makes the request trusted.

## What it costs

Measured with the compiled code on one x86-64 machine, in milliseconds. A build without its proofs, for the measurement only.

| Input | `claim` | `check` |
|---|---|---|
| An ordinary request, in the newest form or the oldest | 0.002 | 0.2 |
| `Signature-Agent` of 64 KB, the slowest of 9 | 0.18 | 0.59 |
| `Signature-Input` of 64 KB, the slowest of 7 | 0.56 | 0.90 |
| A directory of 64 KB, the slowest of 9 | 0.001 | 1.5 |
| All three headers and the directory with 64 KB | 0.32 | 1.9 |

Trying all labels of one header of 64 KB took 4.3 seconds with 32769 labels. The first 4 took under a millisecond.

## What would change with the draft

The version is 01, and the group has not finished. The draft on key directories, draft-meunier-webbotauth-httpsig-directory-00 of
26 June 2026, is now part of it. A new version of this library would be needed if the draft changes one of these:

- **What the address means.** In 01 it is the address of the key set itself, and a bare host is no special case. If bots come to
  have their keys at the root of a host, `Origin` would have to change. When nobody sends the older forms any more, `single` and
  `origin` can go.
- **The `keyid`.** The group has an open proposal to drop the rule that it is the thumbprint.
- **The form of `Signature-Agent`.** It was a string, and is now a dictionary with one address for each label.
- **The tag** `web-bot-auth`, and the parameters that have to be there.
- **The query.** The editors' copy of December 2026 drops it from the fetch too. Then it could be let in here.
- **The algorithms.** The editors' copy describes the `keyid` for ML-DSA keys.

None of these touches the main point: a key counts only for the place that it came from, and a signature only for the
address that it covers.

## For a proof that uses this library

- `Lemmas.Borders` has `one-address`, described above, `one-string`: one string names the same
  place for every label, and `address-whole`: an address is `https://`, its host and the rest. It also has the addresses and
  headers that a wrong definition would get wrong, for each form.
- `Lemmas.Faults` has `accepted-faultless`: no reason for a refusal fits a request that is right. And `key-once`: a
  directory has one key at most for a `keyid`.
- `Lemmas.Examples` evaluates the definitions on the draft's examples in both forms, and computes the thumbprint of its key.
- `admits` in the [tests](tests/src/main.rt) is a small program that proves, from the contracts, that a request that it lets in
  is from the agent at a given place.

## Check the examples

From the Core root, run `python3 -B botauth/tests/reference.py`. It needs no Rattle compiler. It checks the [generated
cases](tests/src/cases.rt) against a model with its own Ed25519. The draft's examples are among them, and
[VECTORS.txt](tests/VECTORS.txt) has their sources. The other cases are our own: every refusal of this library, a request in
the shape that chatgpt.com sends, a bot that claims the address of another in four ways in the old form and in the new one,
addresses at the edges, and both edges of each time. The keys are public, so never use
them for anything else.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //botauth/tests:botauth_vectors
bash botauth/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number of the first that fails. The
[negative control](tests/wrong/src/lib.rt) takes the place of the directory from the request. The prover has to refuse it, at
the clause `agent` and nowhere else.

No independent review.
