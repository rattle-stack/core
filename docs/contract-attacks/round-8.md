# We attacked Web Push

`webpush` encrypts a notification so that only one browser can read it, and makes the signed token that says which server sends it. We attacked
it and its [example](../../examples/push_message/) before the release, with 52 wrong programs and 30 places where we changed the definition and the code
together. The prover refused 60 of the 82 and accepted 22. We found no forged message, no wrong text and no token that `check` should
have refused. We found traps for the people who use it.

## What a user could have done wrong

**Milliseconds.** Many languages count time in milliseconds. `vapid` took such a time and made a token that every push service refuses,
since it ends in the year 59000. It refuses these times now, and the README says seconds.

**A token that ended in 1970.** The contract of our example said that the token ends within 24 hours. It did not say that it has not ended
yet. So a site that sends only dead tokens kept the contract. One more clause refuses it.

**An address of your own machine.** `https://127.1/` and `https://2130706433/` look like names, and an HTTP client goes to 127.0.0.1 with
them. We had written that the library takes only the form that a browser writes, which is not true for hosts of numbers. The README says so
now, and says what to check.

**A line end in the address.** The library looks at nothing behind the host. If a program writes the request itself, a stranger who
subscribes with such an address can add header fields. The README now says to refuse it.

**No contact address.** The standard lets a token name no contact. Mozilla's push service says that there must be one, and
Apple's refuses a token whose contact is not a URL or `mailto:`. Our README said that it may be empty, and now says to give one always.

## What got through

- **A wrong definition with code that agrees (15, fixed).** For example an empty text that has no body, ports up to 99999, or a token that is taken for
  60 seconds after its end. The new lemmas in [`Every`](../../webpush/lemmas/Every.antt) and [`Trust`](../../webpush/lemmas/Trust.antt) refuse all of them.
- **A contract that said too little (2, fixed).** The example above, and a `check` that refuses a buffer that is large enough.
- **No harm (5).** Another true reason for a refusal (4), and work that is done twice (1).

## Two conditions less

The lemma that `check` trusts what `vapid` makes had two conditions that were only tested: that our checker accepts the signature, and that
our JSON reader finds the claims. Both are proved now. So the lemma holds for every secret, address, contact and time that
`vapid` takes, until the token ends.

## Other programs

We wrote a second model from the standards and compared it on 10,000 random and 495 difficult cases, without a difference. OpenSSL 3.0.13 made the same
600 bodies, opened ours, and accepted 600 signatures. We compared 11,244 addresses with the URL parser of Node, and only hosts of numbers differed.

## Limits of this

These were incremental checks. The fixed library goes through the full build like everything else. We sent nothing to a real push
service, and did not measure the running time of this library. We attacked our own work. No independent review.

## The files

[round_8_attacks.txt](round_8_attacks.txt) has every attack with its result, and
[round_8_wrong_bodies.txt](round_8_wrong_bodies.txt) has the wrong programs.
