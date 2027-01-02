# We attacked the library for IP addresses

`ipaddr` reads, writes and checks IP addresses and networks. We attacked it before its release, with 176 wrong programs and definitions. The prover refused
156 and accepted 20. No wrong program that matters got past a contract. What was wrong was in the README and in the lemmas.

## What we had not written

The library is for servers that must not be made to call their own network. So we also asked which addresses `is_global(unmapped(a))` lets through that can lead
inside. We tried 60. It refused 36, such as 169.254.169.254 in every form that we know, 6to4 and Teredo. It let 24 through. It is right about them by the registries of
IANA, but the README did not say enough:

- **Public addresses that are used inside.** 168.63.129.16 leads to the host of a virtual machine at Azure. No registry has a row for it. The same holds for the
  addresses of your own servers, and with IPv6 those are often public. The README said this only in general. It now has the examples, and says what to do.
- **A hole in a list of your own.** Say you block 168.63.129.16 and call `unmapped` first, as the README told you. Then 64:ff9b::168.63.129.16 is still let through, and a network
  with NAT64 can translate it to the address that you blocked. The README now says how to block this form too. For 10.0.0.1 there is no such hole.
- **Prefixes that a network has chosen.** NAT64, 6rd and ISATAP can put an IPv4 address behind any prefix. The README had named only the first.
- **Anycast.** The registry calls 192.0.0.9 reachable, and the nearest router may answer. The README names these blocks now.

## What got through

- **A wrong definition with code that agrees (12, fixed).** In one, 169.254.169.254 was reachable: our lemmas looked only at the borders of each block. In others, 0.0.0.0/0
  had every IPv6 address in it, or `unmapped` changed an address that is not IPv4-mapped. [Lemmas.Edges](../../ipaddr/lemmas/Edges.antt) refuses all twelve. Our test cases had
  seen eleven of them, and now see the last one too.
- **The same answer in another way (8).** All eight are harmless.

## Other programs

We compared the library with a second model, written from the RFCs without a look at the first, on 792,654 calls. There was no difference. Both tables have every row of the two
pages of IANA.

## Limits of this

These were incremental checks. The library goes through the full build like everything else. We tried no real network with NAT64 or ISATAP and no cloud. The list of addresses that a cloud uses
inside is not complete and cannot be. We attacked our own work. No independent review.

Every attempt is in [round_13_attacks.txt](round_13_attacks.txt), and the wrong programs are in [round_13_wrong_bodies.txt](round_13_wrong_bodies.txt).
