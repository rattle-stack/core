# We attacked the library for login servers

`codeflow` has the checks that an OAuth server makes on redirect URIs and on PKCE. We attacked it before its release, with 134 wrong programs and definitions. The
prover refused 113 and accepted 21. No wrong program got past a contract of the library itself. One got past the contract of an example in the README, and people copy examples.

## What we had written wrong

- **The example for the authorization request.** Its contract did not say that the method has to be S256. A program that took a request with `plain` for one with S256 had a
  valid proof. The contract says it now.
- **The same example gave one answer for two cases.** If the redirect URI is wrong, the server must not send anyone there. If PKCE is wrong, it must tell the client at that URI. A
  reader who redirects for both has an open redirector. The example now returns which of the two it is, and it is proved that the client is told only at a URI that is allowed.
- **The example for the token request asked for `redirect_uri` every time.** The draft of OAuth 2.1 has taken it out of this request, so a client that follows only the draft
  would have failed. The example takes both now, and the server says for which clients it may be missing.
- **"If you write `Ok(_)`, check yourself that this is what you want."** That does not even compile. We tried nine ways to lose the answer, and the compiler refused all nine.
- **What a user has to know.** A client that registers itself can call itself native, and its redirect URI can belong to an attacker. The server has to publish that it supports
  PKCE. A tool that takes a free port each time should register `127.0.0.1` and not `localhost`. The README had none of this.

## What got through

- **The example (1, fixed).** See above.
- **A wrong definition with code that agrees (12, fixed).** In two, `10.0.0.1` or `host.docker.internal` counts as the computer of the user. In others `%zz` is an escape, two reasons are
  exchanged, or PKCE is required where it is optional. [Lemmas.Edges](../../codeflow/lemmas/Edges.antt) refuses all twelve.
- **The same answer in another way, or an example that refuses more (8).** All eight are harmless.

## Other programs

We compared the library with a second model on 1,313,682 requests. It was written from the README and the RFCs, without a look at the code. One thing differed: for a
method without a challenge the library says `OnlyMethod`, and the model said `NoChallenge`. Both are refused, and the client gets the same error. The README says so now.

In 47,084 pairs that the library lets through although the two texts differ, 14 readers in Python, Node, Java, Ruby, Go, Swift and C find the same scheme, host, path and query. Only the port differs.
A URI such as `com.example.app:/cb` has no host. libcurl, if it is told to take schemes that it does not know, takes `cb` for one.

## Limits of this

These were incremental checks. The library goes through the full build like everything else. We ran no browser, no phone, no PHP, no .NET and no other OAuth server or client. We did not
measure timing. The one who wrote the attacks had read our first model before. We attacked our own work. No independent review.

Every attempt is in [round_15_attacks.txt](round_15_attacks.txt), and the wrong programs are in [round_15_wrong_bodies.txt](round_15_wrong_bodies.txt).
