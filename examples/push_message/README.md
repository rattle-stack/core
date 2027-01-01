# Send a push message that only the browser can read

A site that sends a [push message](../../webpush/) needs two things for each request: a body that the push service cannot read,
and a field that tells the push service who sends it. This program makes both for one subscription.

```rattle
let Some((n, m)) = message(&secret, contact, &browser, fresh, text, now, &mut field, &mut body) else { return false; };
```

| What is proved if `message` gives two lengths | Clause |
|---|---|
| A receiver whose secret fits the public key of the subscription, with the same `auth`, gets exactly this text from the body | `readable` |
| The body is 615 bytes long, whatever the text is | `even` |
| The field is the one of RFC 8292 for the origin of the endpoint, and its token expires within 24 hours | `signed` |

`main` is the site, the push service and the browser in one. The push service has to refuse the field for another key, for
another origin and after twelve hours. The browser has to get the text, and with another `auth` nothing. The exit code is the
number of the first case that goes wrong, and zero if none does.

On a [Linux proof host](../../README.md#build-and-check):

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //examples/push_message
```

**This is a demonstration.** It sends nothing. The libraries have not been audited.

- **Its secrets and its salt are constants, so everybody knows them.** A real program draws the secret and the salt in `Fresh` from the operating
  system for every message, and never uses them again.
- The endpoint comes from a browser, which may belong to an attacker. Before a server sends a request to it, compare its host
  with the push services that you know, and refuse addresses of your own network.
- A text of more than 512 bytes gives `None`. Use another sum if you need more, the same for all messages.
- The token is made again for each message here. A real program keeps one for each push service until it is about to expire.
