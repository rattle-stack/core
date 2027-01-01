# We attacked the HTTP signatures

`httpsig` checks which bot or agent sent a request, so a loose definition would hurt here most. We attacked it before it was
in a release. We wrote 57 wrong programs and changed the definition and the code together in 12 places. The prover
refused 55 of the 69 and accepted 14. We found no way to pass a forged signature.

For each of the 53 wrong programs that were refused, we also ran it and the real function on an input where they give
different answers.

## What got through

**A wrong definition with code that agrees (10, fixed).** For example `nonce` and `keyid` changed places, `required` meant the
opposite, or a signature was good for one second more after `expires`. The proof only says that the code does what the
definition says, so it passed. Now [`Borders`](../../httpsig/lemmas/Borders.antt) states these points as lemmas, and each of
the 10 is refused. They are single points, and no proof that the definition has no other mistake.

**No harm (4).** Another true reason for a refusal, and work that is done twice or for nothing (3).

## What we found by reading as an attacker

**The example in our README was unsafe.** It did not cover `@path` and `@query`, so a signature for `GET /robots.txt` was also
good for `/export?all=1`. And it compared with the constant `GET`, and not with the method of the request, so a `DELETE`
passed. The library did what its contract says. The example now takes the values from the request and covers both.

**One loop can be slow.** A server that goes through all labels of a header of 64 KB and checks each took 5.7 seconds for a header
of commas, and nobody needs a key to send one. With 4 labels it is under 2 ms. The README now says to stop after a few. These
are measurements on one machine and not a bound.

**Nonces were kept one second too short.** Both edges of the time are in, so a nonce that is kept for `max_age` and twice the
tolerance is forgotten one second before the signature is too old. The README now says one second more.

**Some names were too loose.** `"@query-param"` without its `name`, `"x";name="a"` and `"@method";key="a"` were accepted, and RFC 9421
has none of them. The definition and the code refuse them now.

**What no check of a signature can see.** If a program gives an empty value for a field that is missing, or takes the first of two
equal query parameters, then the signature can be right and the program still works with something else. The README
lists these cases.

## A second model

We wrote a second model from the RFC and compared it with the library on 30,000 cases. 892 were accepted only by the library. In all of them
another member of the header had a wrong form. RFC 8941 would ignore the whole header then, and the library does not read
the other members. The README says so.

## The files

[round_4_attacks.txt](round_4_attacks.txt) has every attack with its result, and
[round_4_wrong_bodies.txt](round_4_wrong_bodies.txt) has the wrong functions.
