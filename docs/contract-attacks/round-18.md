# We attacked the check of a DPoP proof

`dpop` is the server's check of a DPoP proof, RFC 9449. We attacked it before its release, with 114 wrong programs and definitions. The prover refused 103 and accepted 10, and one we
did not finish. One of the 10 is harmless, and the other 9 are fixed. None of them is in the library itself. The worst mistakes were in the
README again. Who followed it to the letter could still let a dead token or a replay through.

## What we had said wrong, or not at all

- **Introspection.** The README offered `binding` and the example `bearer` for the answer of an introspection endpoint. For a token that is revoked or unknown this answer is `{"active":false}`. It has
  no `cnf`, so `bearer` says true. The README had asked for a check of the token first, and did not say that this means `active`. Now it does.
- **How long to keep an entry.** "Until `until` is over" can be read as a lifetime of `until - now` seconds. In the second `until` itself the proof still passes, and by then the entry is gone: a replay. Clocks that
  differ make the gap longer. The README has a section on the store now: one second more, a margin, and what to do before `past` gets longer.
- **A token request without a proof.** We spoke only of requests that have a `DPoP` header. A server that gives a plain bearer token for a tied refresh token without one undoes everything. Also, `tied: None` was
  explained too shortly: if a lookup fails and the server passes None, a thief of the refresh token signs with a key of their own.
- **When to act.** Nothing said that a request must wait for `finish`, what to do if the store does not answer, or that the proof comes before the code is used up.
- **Two `Authorization` headers.** The http module of Node keeps the first and drops the second without a word (18 and 24, we tried it). RFC 9449 asks for 400. We had said nothing.
- **Paths.** A router that reads `%2F` or `//` in another way than the check serves something else than the proof names. And the check cuts the target off at a `#`. Node hands such a target on.
- **Pushed authorization requests.** Section 10.1 says that a `DPoP` header there ties the code like `dpop_jkt`. We had left it out.
- **Two small errors.** A `jti` that is a number is `Jwt(Claim)` and not `Jti`. And a name that is there twice is refused only in the header and for the claims that are read.

## Honest clients that are refused

A check that people switch off protects nobody. The example allowed a clock to be only 5 seconds ahead. Now it is 60. A new table has the harmless refusals and what to do: milliseconds, an `iat` with a
fraction, the algorithm name `Ed25519`, a slash at the end, a proof that is sent twice after a network error, and an `origin` of our own that refuses everybody.

## What got through

- **Definitions (9, fixed).** They could be changed together with the code, and everything that the lemmas say was still true. Four are about URLs: two IP addresses are never the same, a percent sign without digits counts as a
  slash, the target `*` fits each path, and a long `htu` is refused. Three are about the order of the reasons. One lets `BadKey` always say `Private`, and one refuses long bearer tokens. Two would
  let more through: the target `*` and the percent sign. New lemmas refuse all nine: `url-is` and `is-url`, which leave no case of a URL open, `units-broken`, `units-short`, `host-same`, `stages`, `order-is`, `why-bad-key`, `why-jwt`,
  `is-free` and `print-is`.
- **The example `finish` (1, harmless).** A program that calls a first use `NotChecked` gives the same result.

The other 87 wrong programs were refused: 54 for the five public functions and 33 for the four examples. Each was also compiled and run, and gave another answer than the right one. So these contracts
did not have to change. There are 20 new cases.

## A second model

We wrote a second model in Python from the README and the standards. We had read the definitions and the code before, but not the first model. On 704,800 generated inputs, 4,800 of them with real
signatures, and on 100,000 more pairs of URLs, the two give the same answers. The compiled library agrees on 24,000. Four mistakes planted in the second model were found. On the way there were two differences:

- **A point of small order that is written with a number above the prime.** The second model took it for the same point. RFC 8032, 5.1.3, says that decoding fails. That was a mistake in the second model. The library refuses
  such a proof at the signature.
- **`Jwt(NoRoom)` for a token that cannot be read at all.** stack_jwt says with it that every way to read the token has a payload that is too long. If there is no way, that is true too. The
  second model knew only `Signature`. The proof is refused in both.

Both models were written by us from the same texts, so a mistake in how we read a standard could be in both.

## Limits of this

These were incremental checks. The library goes through the full build like everything else. For 5 of the 16 definitions that the prover refused from the start, we did not show that the code agrees with them. The one that is not finished takes each text of 43
characters as a thumbprint. We ran no real authorization server, resource server, proxy or store: what the README says about them comes from the standards and public documentation, and for Node from a
short test. The advice in the README is not proved. We attacked our own work. No independent review.

Every attempt is in [round_18_attacks.txt](round_18_attacks.txt), and the wrong programs are in [round_18_wrong_bodies.txt](round_18_wrong_bodies.txt).
