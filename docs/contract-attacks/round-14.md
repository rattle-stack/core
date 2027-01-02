# We attacked the library for web addresses

`weburl` reads http and https URLs, and accepts only texts that the two standards for URLs read in the same way. We attacked it before its release, with 113 wrong
programs and definitions. The prover refused 98 and accepted 15. No wrong program that matters got past the contract. The worst that we found was a sentence in the README.

## What we had written wrong

- **"So the host that you check is the host that the other program connects to."** We gave 112,363 accepted texts to 34 readers in Python, Node, Go, Java, Ruby, Perl,
  Swift, Rust and C. None of them read another host that exists. But three lose or spoil some hosts. `java.net.URI` of Java 8 gives null for
  `a.1b`, and says nothing. uri-js 4.4.1 makes `:1:2:3:4:5:6:7` of `[::1:2:3:4:5:6:7]`. `URLComponents` of Foundation has no host for `xn--a`. And a proxy looks the name up
  again and connects to what it finds. The README now says: give the address that you checked to the program that connects, and turn proxies off.
- **What a user has to know.** Connect to the address, but check the certificate against the name. An accepted URL can have `$(id)` in it, so it does not belong in the
  command of a shell. The path `//evil.example/x`, used alone, is a URL with another host. The README had none of this.
- **Our example let every port through**, such as 25, the port for mail. It allows 80 and 443 now, and its contract says so.

## What got through

- **A wrong definition with code that agrees (10, fixed).** Most of them refuse too much: the port 25, or a path of more than 2048 bytes. One accepts `:000080`. In one, the port
  8080 comes back as 80. Our lemmas said what a URL cannot be, and too little about what has to be accepted. [Lemmas.Edges](../../weburl/lemmas/Edges.antt) refuses all ten, for
  texts of every length.
- **The same answer in another way, or an example that refuses too much (5).** All five are harmless.

## Other programs

We compared the library with a second model, written without a look at the first, on 1,114,372 texts. There was no difference. 31 of the 34 readers find the same host and port wherever
they read the text. Two refuse some of the texts. The system functions `inet_aton`, `inet_addr` and `inet_pton` of macOS and Linux take none of 555,964 accepted names for an address.

## Limits of this

These were incremental checks. The library goes through the full build like everything else. We ran no browser, no proxy, no Windows, no PHP and no .NET, and connected to nothing. We attacked our
own work. No independent review.

Every attempt is in [round_14_attacks.txt](round_14_attacks.txt), and the wrong programs are in [round_14_wrong_bodies.txt](round_14_wrong_bodies.txt).
