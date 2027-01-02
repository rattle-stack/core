# We attacked the CBOR Web Tokens

`cwt` checks signed CBOR Web Tokens (RFC 8392). We attacked it before the release, with 135 wrong programs and definitions. The prover refused 113 and
accepted 22. No wrong program got past a contract. We found false and missing sentences in the README, and definitions that no lemma would have caught if they
had been wrong.

## What we had written wrong

- **"No key is there twice, whatever the key is."** A signed token with the keys 0.0 and -0.0 in its claims is accepted, and RFC 8949 calls these two
  equal. The seven claims of RFC 8392 have integers as keys, so none of them can be doubled. The README says it right now.
- **"claims.id is checked."** It was signed, and nothing compares it. Somebody could have thought that a token that is sent twice is refused.
- **What a user has to know.** The README now says how to stop a token that is sent again, what a clock at 0 does, that a claim such as `cnf` limits a token
  and is ignored here, when to look at `typ`, and how to work with more than one issuer.

## What got through

- **A wrong definition with code that agrees (18, fixed).** The worst one checks the signature with a key that is built in, and not with yours. Others let
  a token for "*" in for everyone, or ignore claims in the unprotected header. Some return the subject as the issuer, give a wrong reason, or refuse tokens that
  are right. Our lemmas said mostly what an accepted token is like, and little about what has to be accepted. New lemmas say both, and refuse all 18.
- **The same answer in another way (4).** Three programs give the same or an equally true answer. In the fourth, definition and code look at the audience before
  the issuer, and the reason that they give is true either way.

## Other programs

We wrote a second model from the RFCs and compared it with the compiled library on 46,115 difficult and random calls. The only 2 differences are the keys 0.0 and
-0.0 from above. OpenSSL agreed with the library on 400 signatures. It says nothing about CBOR or claims, and we had no second program for those.

## Limits of this

These were incremental checks. The library goes through the full build like everything else. We did not test the running time: a token, its public key and the policy
are no secrets here. We attacked our own work. No independent review.

## The files

[round_11_attacks.txt](round_11_attacks.txt) has every attack with its result, and
[round_11_wrong_bodies.txt](round_11_wrong_bodies.txt) has the wrong programs.
