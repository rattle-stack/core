# We attacked the way from a 401 answer to the authorization server

`mcpmeta` helps a client of an MCP server, or of another OAuth resource, to find the right authorization server. We attacked it before its release, with 113 wrong programs and
definitions. The prover refused 95 and accepted 18. No wrong program gave another answer than the definitions allow. The worst mistakes were in the README: who followed it to the
letter could still give a token away.

## What we had said wrong, or not at all

- **"Keep tokens by issuer" was not enough.** Any MCP server can name an honest authorization server. A client that looks up its access token by issuer alone sends that server the token that it
  holds for another one. Access tokens belong to an issuer and a resource together. This is the most serious mistake of this round.
- **A redirect URI for each server is a weak defence.** We called it enough if the server sends no `iss`. RFC 9700, section 4.4.2.2, says that an attacker can get around it by registering a new client at
  the honest server. Where everybody can register, as MCP wants it, it does not help. The README now says to give `false` if you are not sure.
- **What to store with `state`.** We had left out the token endpoint, the client ID, the redirect URI and the resource. Without the token endpoint a client may send its code to the wrong server.
- **Redirects.** We had spoken only of fetching metadata. Requests with a token, a code or a secret must not follow one either.
- **When to try the next URL.** "If there is none" was not clear. Some servers send an HTML page with the status 200 for each path. Others do not answer at all, and then whoever disturbs the network
  would pick the way. The README now says which answers count. The way back to old servers is open only if all places really answered that there is nothing.
- **Which `resource` to send.** A token for the whole origin is good for everybody on a shared host. And a secret in the query of the URL goes to the authorization server.
- **One thing that we called "as strict" is not in the standard.** Some servers, such as Asana and Figma, have a document at the root that names the full URL. RFC 9728, section 3.3, does not allow its use. The README
  now calls it our own choice.

## Honest servers that are refused

A check that people switch off protects nobody. We fetched the public metadata of well-known servers on 2027-01-02, and the README has a table now with what to do for each kind of refusal. For one slash at the end
it is proved that both texts lead to the same metadata URLs (`server-slash`, `resource-slash`), so a second call with the other text is a full check. Microsoft's document for `common`
names no tenant and no PKCE, and is refused rightly.

## What got through

- **The reader of the header (14, fixed).** The definitions could be changed together with the code, and all lemmas still passed or needed only another proof. Examples: no tab before the equals sign, only one space behind
  `Bearer`, a second `Bearer` that is not noticed if another scheme is between the two, two `resource_metadata` of which the last counts, a wrong end of a string with two backslashes, and two reasons in
  another order. 11 new headers with their meaning and a new lemma, `challenge-why`, refuse all 14. None of them leads to another server by itself, because the same server writes the whole header.
- **Writing into `out` after a refusal (4, fixed).** The contracts of `read_resource` and `read_endpoint` did not say what is in `out` if the document is refused. A program could have left the
  address of a refused server there. Now they say that `out` stays as it was, except for the four reasons where the refused text itself was read.

Nothing got through for the two examples in the README. Their contracts were exact.

## A second model

We wrote a second model in Python from the README and the standards, before we looked at the first. On 850,000 generated inputs the two gave the same answers, so there was no difference to explain. Three
mistakes planted in the second model were found. The compiled library agreed with it on 396,000 more inputs.

Both models were written by us from the same texts, so a mistake in how we read a standard could be in both.

## Limits of this

These were incremental checks. The library goes through the full build like everything else. We ran no client against a real server: we only fetched public documents, and we signed in nowhere. For 6 of the 16
definitions that the prover refused from the start, we did not show that the code agrees with them. The advice in the README is not proved. We attacked our own work. No independent review.

Every attempt is in [round_17_attacks.txt](round_17_attacks.txt), and the wrong programs are in [round_17_wrong_bodies.txt](round_17_wrong_bodies.txt).
