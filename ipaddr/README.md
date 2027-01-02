# stack_ipaddr

Reads and writes IPv4 and IPv6 addresses, reads networks such as 10.0.0.0/8, tells whether an address is in a network, and tells
whether an address is globally reachable by the registries of IANA. Use it where a program decides by an address: a webhook that must
not reach the own network, or a list of allowed clients.

Each public function is proved against a [definition](specs/Defs.antt) that quotes the RFC, for every input. Nothing allocates and
nothing can panic.

**Read this before use.**

- **Check the address, and then connect to that address.** If you check what a name stands for and then connect to the name, the
  name is looked up again, and the second answer can be another address. This is called DNS rebinding. This library knows nothing
  about names. Look the name up once, check every address that you may use, and give the checked address to the function that
  connects. Do it again for each redirect. A proxy between you and the server looks the name up again too.
- **The library is not audited. No independent review.**
- **The tables are those of IANA on 2027-01-02.** The registries change. Nothing here looks for a new version: see
  [below](#when-a-registry-changes).
- **`is_global` does not know your network.** It says what the registries say about a block, and nothing about who uses an address. It is
  true for these, and they can lead inside:
  - your own public addresses, also those of the server itself. With IPv6, servers inside often have an address in `2000::/3`;
  - public addresses that a cloud uses inside: [`168.63.129.16`](https://learn.microsoft.com/en-us/azure/virtual-network/what-is-ip-address-168-63-129-16)
    at Azure, and at Google Cloud [`199.36.153.4/30` and `199.36.153.8/30`](https://docs.cloud.google.com/vpc/docs/configure-private-google-access)
    with their IPv6 ranges. This list is not complete. The metadata addresses `169.254.169.254` and `fd00:ec2::254` are refused;
  - prefixes that a network has chosen for itself and that have an IPv4 address inside, see below.

  Block these yourself with `contains`, or let the program connect from a place that cannot reach them. If you can list what is
  allowed, do that instead.
- **An IPv4 address can be written inside an IPv6 address.** `::ffff:10.0.0.1` is not in `10.0.0.0/8`, because `contains` never mixes the
  two kinds. Call `unmapped` first. Without it a list of blocked IPv4 networks lets the mapped form through. The same holds if you compare two
  addresses with `==`.
- **Other forms with an IPv4 address inside are not taken apart by `contains` or `unmapped`**: NAT64 (`64:ff9b::/96`), 6to4, Teredo and
  `::10.0.0.1`. `is_global` has an answer for each of them, in the [table](#decisions). It cannot know the prefix that a network
  has chosen for its own NAT64 (RFC 6052 section 2.2), for 6rd (RFC 5969) or for ISATAP (RFC 5214). If your network or your provider
  has one, block it yourself.
- **If you block IPv4 networks of your own, block them in `64:ff9b::/96` too.** `is_global` is true for `64:ff9b::168.63.129.16`, and
  `unmapped` does not open it. For the network a.b.c.d/n that is the network 64:ff9b::a.b.c.d/(96 + n). If your network has no NAT64,
  block all of `64:ff9b::/96`.
- **That a text is refused here does not show that other programs refuse it.** Use the address that you get, not the text. Then
  it does not matter that somebody else reads `010.8.8.8` as 8.8.8.8.
- Zone ids such as `fe80::1%eth0`, ports, brackets and names are refused.

## Use

An address that a user gave, if a server may connect to it:

```rattle
use stack_ipaddr::{Address, is_global, read_address, unmapped};

fn target(text: &[u8]) -> Option<Address> {
    let address = unmapped(read_address(text)?);
    if is_global(address) { Some(address) } else { None }
}
// target(b"8.8.8.8") and target(b"::ffff:8.8.8.8") are Some(Address::V4(0x08080808)).
// target(b"169.254.169.254"), target(b"::ffff:127.0.0.1") and target(b"0177.0.0.1") are None.
```

A network:

```rattle
use stack_ipaddr::{read_address, read_network, unmapped};

let Some(office) = read_network(b"192.0.2.0/24") else { return false; };
let Some(client) = read_address(text) else { return false; };
office.contains(unmapped(client))
```

And to write an address:

```rattle
use stack_ipaddr::{Address, write_address};

let mut out = [0u8; 39];
let size = write_address(Address::V6(0x20010db8_00000000_00000000_00000001), &mut out);
// out[..size] is 2001:db8::1
```

| Function | Contract |
|---|---|
| `read_ipv4(text) -> Option<u32>` | `Some(a)` exactly if the text is `specs.dotted a`: four numbers from 0 to 255 with dots between them and no zero in front |
| `read_ipv6(text) -> Option<u128>` | `Some(a)` exactly if `specs.IsIpv6 a text`: one of the three forms of RFC 4291 section 2.2 |
| `read_address(text) -> Option<Address>` | `Some(address)` exactly if the text is one of the two for this address |
| `write_address(address, out: &mut [u8; 39]) -> usize` | `out` starts with the text, the result is its length, and the rest of `out` is unchanged. The text is `specs.IsWritten`, the one of RFC 5952. It is read as the same address |
| `unmapped(address) -> Address` | The IPv4 address for `::ffff:a.b.c.d`. Every other address is unchanged |
| `read_network(text) -> Option<Network>` | `Some` exactly if the text is an address, a slash and a length, and no bit behind the prefix is set |
| `Network::new(start, length: u8) -> Option<Network>` | `Some` exactly if the length is at most 32 or 128 and no bit behind the prefix is set |
| `network.start()`, `network.length()` | The first address and the length |
| `network.contains(address) -> bool` | True exactly if the address is of the same kind and its first `length` bits are those of the network |
| `is_global(address) -> bool` | `specs.global address`: the longest block of the registry with the address in it decides. See below for the rest |

None of them has a `requires`. `Address` is `V4(u32)` or `V6(u128)`. The first bit of the address is the highest one of the number, so
127.0.0.1 is `0x7f000001`.

## Decisions

| Question | Decision and reason |
|---|---|
| `0177.0.0.1`, `010.8.8.8`, `127.0.0.01` | Refused. Some programs read such a part as octal and others as decimal, and then a check and a connection see different addresses ([CVE-2021-29921](https://nvd.nist.gov/vuln/detail/CVE-2021-29921), [CVE-2021-28918](https://nvd.nist.gov/vuln/detail/CVE-2021-28918)). RFC 3986 section 3.2.2 has no such form |
| `127.1`, `2130706433`, `0x7f.0.0.1` | Refused, for the same reason |
| An IPv4 address at the end of an IPv6 one | Accepted for the last two pieces of every address, as RFC 4291 allows. It is as strict as alone |
| `::` for one group, `1:2:3:4:5:6:7::` | Accepted. RFC 4291 section 2.2: "one or more groups of 16 bits of zeros". RFC 5952 says not to write it, and `write_address` does not |
| `::` for no group, `1:2:3:4::5:6:7:8` | Refused, by the same sentence |
| Zeros in front of a piece, capital letters | Accepted, with at most four digits. They are not written |
| What is written with dots | IPv4 addresses and `::ffff:0:0/96`. RFC 5952 section 5 recommends dots also for other known prefixes. `64:ff9b::` is written without them |
| `10.0.0.1/8` | Refused. The address has bits behind the prefix, and it is not clear what was meant |
| `10.0.0.0/08`, `10.0.0.0`, `10.0.0.0/255.0.0.0` | Refused. Write the length, without a zero in front |
| An address in no row of its registry | IPv4: reachable. IPv6: only in `2000::/3`, the only part that IANA has given out for such use. RFC 3587 section 2 says that this may change, and that programs should not take 2000::/3 as special. For a check that keeps things out, no is the safer answer |
| Multicast, `224.0.0.0/4` and `ff00::/8` | Not reachable. The registries do not list it. There is no TCP connection to it, and a UDP datagram would be for every listener |
| Anycast services such as `192.0.0.9`, `192.0.0.10`, `2001:1::1` to `2001:1::3`, AMT and AS112 | Reachable, as the registry says. The nearest server answers, and that can be a router or a server of your own network. To keep them out, block `192.0.0.0/24`, `192.31.196.0/24`, `192.52.193.0/24`, `192.175.48.0/24`, `2001::/23` and `2620:4f:8000::/48` |
| An empty column or "N/A" | Not reachable. This is so for `192.88.99.0/24`, `2001:10::/28`, Teredo (`2001::/32`) and 6to4 (`2002::/16`). The last two hold an IPv4 address that is not looked at |
| `::ffff:0:0/96`, IPv4-mapped | Not reachable, as the registry says, whatever the IPv4 address is. So if you forget `unmapped`, `is_global` says no too often and not too seldom |
| `64:ff9b::/96`, NAT64 | As the IPv4 address in it. The registry says reachable. But a translator could take a packet for 64:ff9b::7f00:1 to 127.0.0.1, and RFC 6052 section 3.1 says: "The Well-Known Prefix MUST NOT be used to represent non-global IPv4 addresses" |
| `64:ff9b:1::/48`, NAT64 in a local network | Not reachable, as the registry says |
| `::/96`, the old IPv4-compatible addresses, and `fec0::/10`, site-local | Not reachable. But for `::1` and `::`, which have rows of their own, they are in no row, and they are not in 2000::/3 |

## When a registry changes

The two tables are in [specs/Registry.antt](specs/Registry.antt), one line for each row of the page, in the order of the page and with its
name. The code has them again, and the proof compares the two. To bring them up to date, change the rows in the
specification, in `src/lib.rt` and in `tests/reference.py`, save the two pages, and run

```sh
python3 -B ipaddr/tests/reference.py --pages ipv4.html ipv6.html
python3 -B ipaddr/tests/reference.py --write
```

The first compares every row and both dates with the pages. The second makes the lemmas and cases about the borders of each block.

## For a proof that uses this library

- `Lemmas.Closing` has the definitions once more in other words, in both directions. `decimal-plain` and `plain-decimal`: a number is
  written with one to three digits and no zero in front. `dotted-four` and `four-dotted`: an IPv4 address is four of them. `address-one`:
  a text stands for one address only. `contains-bits` and `bits-contains`: an address is in a network exactly if each of the first bits is
  the same. `decide-decided`: the longest block with the address in it gives the answer, and without one it is the default.
  `unmapped-is` and `mapped-is` say which addresses become an IPv4 address.
- `Lemmas.Examples` has texts that are right and texts that are wrong, from the RFCs and from the CVEs above, and networks with
  addresses inside and outside. `first-run` and `not-second-run` are an example of RFC 5952 for writing.
- `Lemmas.Edges`: `four-decided`, `multicast-four`, `nat64-four` and `six-decided` say for every address what decides whether it is
  reachable. `unmapped-other`: nothing but an IPv4-mapped address changes. `network-bits` and `bits-network`: a network is a start whose
  bits behind the prefix are 0.
- `Lemmas.Borders` has `global4` and `global6`, which `is_global` uses, at the first and last address of each block, and at the addresses before and behind.
- `Lemmas.Written`: `written-reads` is the round trip, and `canonical-one` says that RFC 5952 gives one text.
- `target` and `there_and_back` in the [tests](tests/src/main.rt) prove, from the contracts alone, that what the example above lets in is
  reachable, and that an address which is written and read again is the same.

## Check the examples

From the Core root, run `python3 -B ipaddr/tests/reference.py`. It needs no Rattle compiler and no network. It has a model of its own,
makes the [cases](tests/src/cases.rt) and `Lemmas.Borders`, and compares the tables in the specification and in the code with its own.
[VECTORS.txt](tests/VECTORS.txt) says where the cases come from.

It also compares the model with the module `ipaddress` of the Python that runs it, on about 100,000 texts, 80,000 networks and 130,000
addresses. It fails if there is a difference that is not in this list. With Python 3.14.7 and 3.15.3 they are:

| | Python | Here |
|---|---|---|
| `fe80::1%eth0` | An address with a zone id | Refused |
| `10.0.0.0/08`, `10.0.0.0`, `10.0.0.0/255.0.0.0` | Networks | Refused |
| `is_global` for `::ffff:8.8.8.8` | The answer for 8.8.8.8 | False. Call `unmapped` first |
| `is_global` for multicast | True | False |
| `is_global` for `64:ff9b::7f00:1` | True | False, as for 127.0.0.1 |
| `is_global` for `192.88.99.0/24` | True: it has no row for the block | False: the column is empty |
| `is_global` for `100:0:0:1::/64` and `5f00::/16` | True: its table is older | False |
| `is_global` for `2001:1::3` | False: its table is older | True |
| `is_global` for `4000::` and others in no row outside of 2000::/3 | True | False |

Python 3.9.6 has a still older table, and it writes `::ffff:1.2.3.4` as `::ffff:102:304`.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //ipaddr/tests:ipaddr_vectors
bash ipaddr/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number of the first group with one that fails. The
[negative control](tests/wrong/src/lib.rt) forgives a zero in front of an IPv4 address. The prover has to refuse it, at the clause
`found` and nowhere else.
