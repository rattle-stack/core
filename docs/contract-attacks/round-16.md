# We attacked the gate for a local server

`localgate` decides whether a request that perhaps comes from a browser may reach a server on a person's own computer. We attacked it before its release, with 103 wrong
programs and definitions. The prover refused 94 and accepted 9. No wrong program got past the contract of `admit`, `is_sound` or `local`. What was missing was in the README, and some
of it matters more than any of the 9.

## What we had not said

- **A proxy can undo the check.** nginx puts its own `Host` in place of the one that the browser sent, unless you tell it not to. So do development servers with
  `changeOrigin`. Then every request seems to ask for `localhost`, and DNS rebinding works again. We read this in the documentation of nginx and did not run it.
- **Our advice for the end of a login was dangerous.** We wrote that such a path should be handled on its own. Who does that leaves out the check of `Host`. The README now says which one
  refusal may be ignored there, and why that is enough.
- **"Never bind to `0.0.0.0`" cannot be followed in a container.** The README says now what to do there.
- **What still gets in.** To a name such as `http://box.lan`, browsers do not say that a request comes from another site. 71 kinds of requests without an `Origin` were
  admitted there, 70 with `GET` and one with `HEAD`. An extension with the right to `localhost` gets a `GET` through as well. So does a service worker that an older server left on the same port,
  also with `POST`, because for the browser it is the same origin.
- **How to get it right in practice.** Node drops a second `Host` in `request.headers`. Chrome sends `Origin: null` for your own forms if the page has the referrer policy
  `no-referrer`. A page on your list cannot send JSON until the server answers two more CORS fields.

## What got through

- **The example in the README (5, fixed).** Its contract said when the status may be 200, and nothing else. One program let images and links of other sites through. Others never said 200, or
  gave 204 in place of 403. The contract now says exactly when it is 200, and which status each reason has.
- **A wrong definition with code that agrees (3, fixed).** With `0.0.0.0`, `host.docker.internal` or `localhost.` as a fourth name of `local`, all proofs passed.
  [Lemmas.Local](../../localgate/lemmas/Local.antt) refuses all three.
- **The three names in another order (1).** That is harmless.

## Real browsers

We sent the library what Chrome for Testing 156 and Firefox 161 really send, more than 1,050 different requests from each: links, frames, forms, images, redirects, service workers, WebSockets, server-sent
events, prefetches and more. They came from other sites, from other ports and after DNS rebinding. None of them was admitted to `localhost`, `127.0.0.1` or `[::1]`.

We also compared the library with a second model, written from the README and the standards without a look at the first, on 800,000 policies with a request. There was no difference.

## Limits of this

These were incremental checks. The library goes through the full build like everything else. We ran no Safari, no phone, no Windows, no HTTP/2, no TLS, no proxy and no container. All pages came from
this computer, so the browsers' own question before a public page may reach it never came. For two of the wrong definitions that the prover refused, we did not show that the code
agrees with them. We attacked our own work. No independent review.

Every attempt is in [round_16_attacks.txt](round_16_attacks.txt), and the wrong programs are in [round_16_wrong_bodies.txt](round_16_wrong_bodies.txt).
