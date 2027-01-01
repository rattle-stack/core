# stack_webpush

Send an encrypted notification to a browser: the body of the request, and the signed token that says which server sends it.
Also the two other sides, for tests and for programs that are one: what the browser does to open the message, and what the push
service does to check the token.

It follows RFC 8291 (message encryption for Web Push), RFC 8188 with one record (the content coding `aes128gcm`) and RFC 8292
(VAPID). Each public function is proved against a [definition](specs/Defs.antt) written from them, for every input. None has a
`requires`. Nothing allocates and nothing can panic.

**Read this before use.**

- **The library is not audited. Do not protect real secrets with it.**
- **The proofs cover the output, not timing or other side channels.** Secrets go through
  [`stack_p256dh`](../p256dh), [`stack_p256sign`](../p256sign) and [`stack_aesgcm`](../aesgcm), and their READMEs say what was
  measured. Nothing erases copies of a secret from the stack.
- **Every message needs a new random secret and a new random salt, and both are never used again.** This library draws
  no random numbers: take 32 and 16 bytes from the operating system. With the same pair, two messages to one browser have the same
  key and nonce. Then whoever sees both bodies learns how the texts differ, and can forge messages that the browser accepts. `seal`
  takes `Fresh` by value and it cannot be copied, which stops an accident and not a wrong source.
- **The endpoint URL comes from the browser, so it comes from a stranger.** Your server will send a request to it. Before
  that, compare its host with a list of the push services that you know. If you take others, resolve the name, refuse private, loopback and
  link-local addresses, connect to the address that you checked, and do not follow redirects. `origin` does none
  of this: `https://localhost` and `https://10.0.0.1` are right origins. So are `https://127.1` and `https://2130706433`, with
  which an HTTP client goes to 127.0.0.1. So do not search the host for `127.` or `10.`.
- **Refuse an endpoint with a byte below 33 or above 126.** `origin` and `vapid` look at nothing behind the host. If your program writes
  the request line itself, a line end in the path lets a stranger add header fields to your request.
- **Times are seconds since 1970, not milliseconds.** `vapid` refuses an expiry above 99999999999, which catches the usual mistake.
- **One key pair signs the tokens, and does nothing else.** RFC 8292 demands that it is not one that encrypts
  messages, so it must never be a `Fresh` secret. Do not use it for logins or other tokens either. Keep it:
  the subscriptions are tied to it, and with a new key browsers have to subscribe again.
- **A token says who sends, and not what.** It does not cover the body. Anyone who gets a copy can use it for that push service
  until it expires.
- **No theorem here is about an attacker.** That P-256, HKDF, AES-GCM and ECDSA resist one is an assumption.

## Use

A browser subscribes with your public key as the `applicationServerKey`: `stack_p256sign::public_key(&secret)` with a byte 4 in
front. It gives you the endpoint, `p256dh` (65 bytes) and `auth` (16 bytes), the last two in base64url.

```rattle
use stack_webpush::{Fresh, Subscription, seal, vapid};

// `random_secret` and `random_salt` are new from the operating system, for this message alone.
let to = Subscription { public_key: &p256dh, auth_secret: &auth };
let fresh = Fresh { secret: random_secret, salt: random_salt };
let mut body = [0u8; 4096];
if text.len() > 512 { return false; }
let padding = 512 - text.len();    // every body has the same length
let Ok(size) = seal(&to, fresh, text, padding, &mut body) else { return false; };

let mut field = [0u8; 1589];
let expires = now + 43200;         // 12 hours
let Ok(length) = vapid(&secret, endpoint, b"mailto:push@example.com", now, expires, &mut field) else { return false; };
```

Then send a `POST` to the endpoint, over HTTPS:

```text
Authorization: the first `length` bytes of `field`
Content-Encoding: aes128gcm
TTL: how many seconds the push service keeps the message. Without it the answer is an error 400
```

and the first `size` bytes of `body`. [`examples/push_message`](../examples/push_message) is a whole program.

| Function | Contract |
|---|---|
| `body_len(text, padding) -> Option<usize>` | `103 + text + padding`, or `None` if that is above 4096 |
| `seal(to, fresh, text, padding, out) -> Result<usize, Refusal>` | `Ok(size)`: the first `size` bytes of `out` are `specs.sealed` of the input, and the rest is as it was. `Err`: `out` is as it was |
| `open(secret, auth_secret, body, out) -> Result<usize, Refusal>` | `Ok(size)`: `specs.opened` of the body is a text of `size` bytes, and `out` is that text and then zeros. `Err`: `out` is zeros |
| `origin(url) -> Option<&[u8]>` | The scheme, host and port of an `https` URL in the form described below, or `None` exactly if it is not in that form |
| `vapid(secret, endpoint, subject, now, expires, out) -> Result<usize, Refusal>` | `Ok(size)`: the first `size` bytes of `out` are `specs.authorization` for the origin of the endpoint, the expiry and the subject, and the rest is as it was. The expiry is after `now` and at most 24 hours after it. `Err`: `out` is as it was |
| `check(authorization, audience, subscription_key, now, out) -> Result<Sender, Refusal>` | `Ok(sender)`: `specs.Trusted` holds, which says that the field has one token and one key, the signature is right for that key, the token names this audience, and it expires within 24 hours. `out` is the claims and then zeros. `Err`: `out` is zeros |

`Err(why)` comes only if `specs.Because… why` holds. If several things are wrong, the contract says that the reason is true, and not that it is the
first one.

## What they see

- **The push service** sees who sends to whom, when, your contact address, the length of the body and all header fields, and your network
  address. It does not see the text. It can drop, delay and repeat messages.
- **The length of the text shows unless you pad.** `body_len` depends only on the sum of text and padding. Fill every message up to the
  same sum, as the example above does.
- **The browser** gets the text, and knows that it comes from somebody with the `auth` value and its public key. Whoever steals your
  table of subscriptions can make messages that open. Keep the table secret, and the endpoint URLs in it too. To send them, a thief
  also needs your signing key, if the push service holds the subscription to it.
- The header fields are not protected. A browser must not trust them more than the push service.

## The token

- **The audience is the origin of the endpoint**, such as `https://push.example.net`, and never your own site. `vapid` takes it from the
  endpoint. So one field serves for all subscriptions at that origin until it expires, and RFC 8292 encourages you to use it
  again: push services can then remember that they checked it. Do not send it to another origin.
- **24 hours are the limit**, counted from `now`. If your clock is ahead of the push service's, a token with
  the full day is too long for it. 12 hours leave room.
- **The subject** is how the push service reaches you: `mailto:` or `https:`. **Always give one.** RFC 8292 lets
  it be empty, and then there is no `sub`. But [Mozilla](https://mozilla-services.github.io/autopush-rs/http.html) says that the claims must
  have one, and [Apple](https://developer.apple.com/documentation/usernotifications/sending-web-push-notifications-in-web-apps-and-browsers)
  refuses a token whose subject is not a URL or `mailto:`. Write a whole address: `vapid` also takes `mailto:` with nothing behind it, and a push
  service may refuse that. A quote, a backslash, a space, a control character
  or a byte above ASCII is refused and not escaped.
- The claims have at most 1024 bytes, and the field at most 1589.

## For a push service, or a test of one

- `audience` is your own origin. Never take it from the request.
- **Give `subscription_key` if the subscription is restricted to one.** Without it, `check` says only that the sender has some key pair,
  and everybody can make one.
- RFC 8292 wants a request refused if its message is encrypted with the key that signs the token. That is for you: compare bytes 21 to 85 of the
  body with `sender.key`.
- `check` takes no clock difference. A token is too old from the second `exp` on.
- It reads `exp`, `nbf`, `iat` and `aud`, and not `sub`. Nobody checked the contact in it.
- Limit the length of the field before you call. Do not pass the token on to the browser.

## Where this is strict

- **The endpoint has to be in the normal form:** `https://`, small letters, digits, `-`, `_` and `.` in the host, and a port only if it is not 443. It may
  have no user name and no IPv6 address. Browsers give it in this form, with names in other scripts as punycode. Only hosts of numbers
  differ: a browser writes `https://127.0.0.1` for `https://127.1`, and both are taken here.
- **The field may have no quotes.** RFC 9110 lets a parameter stand in quotes, and this is refused as `Header`. So is a
  field with two of `t` or `k`, or with a space around `=`. The order, capital letters in names, and unknown parameters do not matter.
- **`open` takes one record**, which ends with the delimiter 2 and zeros. RFC 8291 lets a receiver ignore the record
  size, and this one refuses a record that is longer than its size, and a size below 18. A `keyid` that is not 65 bytes long is refused.
- `seal` always writes the record size 4096. `open` also takes a record that is exactly as long as its size, as RFC 8188 does.
- Mozilla's documentation says that some connections take only 2744 bytes and not 4096. Keep messages short.

## What is proved, and what is not

- `open-seal` in [`Lemmas.Messages`](lemmas/Messages.antt): for every text, `opened` gives back what `sealed` made, if the
  subscription has the public key of the receiver's secret and the same `auth`. It has no other condition.
- `made-trusted` in [`Lemmas.Trust`](lemmas/Trust.antt): a field from `vapid` is one that `check` trusts, at every time from `now` until
  it expires, for its origin and for its key. It has no other condition.
- `origin-plain`: an origin that `origin` gives has no byte that JSON would escape. `value-says`: the field holds the one token and the one key that
  went into it.
- [`Lemmas.Borders`](lemmas/Borders.antt) has the values that a wrong definition would get wrong: the order of the two keys, the zero bytes of
  the info strings, the delimiter and the padding, the sizes 3993 and 4096, the day, the origin, and subjects that
  would break the JSON.
- [`Lemmas.Every`](lemmas/Every.antt) says for every input what `Borders` says for single ones: that each text has a body, which bytes a host may
  have, which times are right, and what a trusted sender has.
- [`Lemmas.Examples`](lemmas/Examples.antt): the prover computes the example of RFC 8291 from its shared secret to the
  last byte of the body. The two steps on the curve before it are run by the tests, and not computed by the prover.
  [`Lemmas.Tokens`](lemmas/Tokens.antt) computes the field of RFC 8292 from its key, claims and signature.
- Not proved: anything about timing, about secrecy or forgery, or that your random numbers are random.

## Check the examples

From the Core root, run `python3 -B webpush/tests/reference.py`. It needs no Rattle compiler. It has its own P-256, AES-GCM and
token check, compares them with every value that the three RFCs print, and checks that the [generated cases](tests/src/cases.rt) are current.
[VECTORS.txt](tests/VECTORS.txt) has the sources. The other cases are our own: every refusal, each field of a body and of a token
changed, and the borders of the size and of the times. The keys are public, so never use them.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //webpush/tests:webpush_vectors
bash webpush/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number of the first that fails. It also proves that a message
which it seals and opens comes back. The [negative control](tests/wrong/src/lib.rt) is a push service that forgets to give the key of
the subscription. The prover has to refuse it, at the clause `owner` and nowhere else.

No independent review.
