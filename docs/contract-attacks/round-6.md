# We attacked the check for bots

`botauth` says which bot or agent sent a request, so a mistake in it lets one bot pass as another. We attacked it before it
was in a release, with 59 wrong programs and 19 places where we changed the definition and the code together. The prover
refused 56 of the 78 and accepted 22. We found no request that the library gives to the wrong agent if it gets the right values.
But our own README told people to pass in a wrong one.

## The example let a bot be impersonated

The signature covers the host that the bot visited. Our example took that host from the request. So a site that a famous bot visits
could send the bot's headers on to you, with its own name in the `Host` header, and your server let it in as the famous bot.
The library did what its contract says: the signature was right for the host that it was given.

The example now uses the server's own name. The README of [`httpsig`](../../httpsig/), which is in Core 0.19.0, had the same mistake. If you copied
an example from there, change the value of `@authority` to your own host name.

## What got through

**A wrong definition with code that agrees (18, fixed).** For example a request with no `expires`, a path in place of the host, or a
`keyid` that is read from the nonce. Now the lemmas in [`Borders`](../../botauth/lemmas/Borders.antt) state these points, and each of
the 18 is refused. They are single points, and no proof that the definition has no other mistake.

**No harm (4).** Another true reason for a refusal (2), and work that is done twice (2).

## What else we found by reading as an attacker

**A stolen key lives as long as your copy.** A bot takes a stolen key out of its directory, and you notice only when you fetch again.
We had written to fetch again if a key is missing, and that never happens here. The README now says to let a copy end.

**A query or a body that nobody signed.** Many bots sign only the host. Then anyone with a copy of the request can add
`?export=all` or another body. The example now refuses a query that was not signed, and the README says how to check a body.

**Ports above 65535.** `https://famous.example:65979` passed, and a program that keeps 16 bits of the port would connect to 443. The
definition and the code refuse it now.

**Addresses that are your own machine.** `https://127.1/` and `https://2130706433/` pass, as names do that lead into your network. The
library does not look at what a name means. The README lists more of them and says what to check before a fetch.

**One sentence was wrong.** We wrote that a header never has two forms. It can, for two labels. For one label there is one.

## A second model

We wrote a second model from the drafts and compared it on 20,000 requests. Both accepted 1,586, with the same agent each time. One
more was accepted only by the library: it had a comma at the end of `Signature-Input`, and the member that counts was right.

## Limits of this

These were incremental checks. The fixed library goes through the full build like everything else. We sent nothing to real
bots or their companies. We attacked our own work. No independent review.

## The files

[round_6_attacks.txt](round_6_attacks.txt) has every attack with its result, and
[round_6_wrong_bodies.txt](round_6_wrong_bodies.txt) has the wrong programs.
