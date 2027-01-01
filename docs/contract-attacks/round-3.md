# We attacked new contracts before their release

The first two rounds were mostly about libraries that people could already use. This one came first: `cbor`, `hmac512`
and `hkdf512` were attacked before they were in a release. We wrote 70 wrong programs, 55 of them for `cbor`. The prover
refused 61 and accepted 9. None of the 9 is a bug in our code.

For 59 of the 61 we also ran the wrong program and the real one on an input where they give different answers. So they were
refused because they are wrong, and not because a proof no longer fitted. The other two are a panic and a changed
constant.

## What got through

**A wrong definition with code that agrees (3, fixed).** A proof compares the code with our definition. If both make the
same mistake, it passes. We changed both together in three places: simple values 24 to 31, which RFC 8949 does not have,
and the smallest number that fits in a half and in a single. Each time everything was proved. The test program would have
caught all three, but it runs only examples. Now [`Examples`](../../cbor/lemmas/Examples.antt) states the border cases as
lemmas, and a definition that gets one of them wrong is refused. These are single points. They do not show that the
rule is right for every number.

**What a contract about results cannot see (6, open).** A comparison of tags that stops early, a key byte that is in the
output buffer for a moment, a write that is undone, work that nobody needs (2), and 64 MB on the stack. For the comparison there is a
[timing test](../../timing/README.md).

## What the README said and the code did not do

`cbor` was compared with a second decoder that was written from the RFC alone, on 646,576 texts. Both accept the same
ones. But the second one also pointed at bignums that would fit in an integer or start with a zero byte. Section 3.4.3 rules
those out for the deterministic form, and our README said that the reader takes only that form. It does not look into tags,
so it accepts them. The README says so now.

## How slow can it get?

For hostile inputs of 1 MB, on one machine, `parse` took at most 9 ms. A program that walks through a whole item took up
to 0.26 s, because each level of nesting is read again. Those are measurements and not a bound.

## The files

[round_3_attacks.txt](round_3_attacks.txt) has every attack with its result, and
[round_3_wrong_bodies.txt](round_3_wrong_bodies.txt) has the wrong functions.
