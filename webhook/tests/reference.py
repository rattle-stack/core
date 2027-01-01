"""Check signed webhooks against a model of our own and generate the Rattle cases.

The model uses Python's hmac, hashlib, base64 and re. It needs no other package and no network. Each case also
names the outcome that is expected by hand, and the model has to agree.

vectors.json holds the published examples, and VECTORS.txt says where they come from. All other webhooks are made
here, with the secrets of those examples or with test secrets.
"""

import argparse
import base64
import hashlib
import hmac
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
VECTORS = json.loads((HERE / "vectors.json").read_text(encoding="utf-8"))
FIVE_MINUTES = 300


def tag(key, message):
    return hmac.new(key, message, hashlib.sha256).digest()


# ---- The model

def read_secret(secret):
    """The key of a Standard Webhooks secret, or None."""
    if not secret.startswith(b"whsec_"):
        return None
    text = secret[6:]
    try:
        key = base64.b64decode(text, validate=True)
    except ValueError:
        return None
    return key if base64.b64encode(key) == text and 24 <= len(key) <= 64 else None


def clock_fault(timestamp, now, tolerance):
    """What is wrong with a timestamp, or its time."""
    if not re.fullmatch(rb"0|[1-9][0-9]*", timestamp) or int(timestamp) >= 2**64:
        return "Timestamp"
    time = int(timestamp)
    if now - time > tolerance:
        return "TooOld"
    return "TooNew" if time - now > tolerance else time


def sign_standard(key, name, timestamp, body):
    return b"v1," + base64.b64encode(tag(key, b"%s.%s.%s" % (name, timestamp, body)))


def verify_standard(secret, name, timestamp, signatures, body, now, tolerance):
    key = read_secret(secret)
    if key is None:
        return "Secret"
    if not name or b"." in name:
        return "Id"
    time = clock_fault(timestamp, now, tolerance)
    if isinstance(time, str):
        return time
    entries = signatures.split(b" ")
    if not all(re.fullmatch(rb"[^,]+,.+", entry, re.DOTALL) for entry in entries):
        return "Malformed"
    return time if sign_standard(key, name, timestamp, body) in entries else "Signature"


def sign_github(secret, body):
    return b"sha256=" + tag(secret, body).hex().encode()


def verify_github(secret, header, body):
    if not secret:
        return "Secret"
    if len(header) != 71 or not header.startswith(b"sha256="):
        return "Malformed"
    return None if header == sign_github(secret, body) else "Signature"


def sign_stripe(secret, timestamp, body):
    return b"v1=" + tag(secret, timestamp + b"." + body).hex().encode()


def verify_stripe(secret, header, body, now, tolerance):
    if not secret:
        return "Secret"
    fields = header.split(b",")
    times = [field[2:] for field in fields if field.startswith(b"t=")]
    if len(times) != 1:
        return "Malformed"
    time = clock_fault(times[0], now, tolerance)
    if isinstance(time, str):
        return time
    return time if sign_stripe(secret, times[0], body) in fields else "Signature"


# ---- The cases: a name, the arguments, and the outcome. An outcome of None means that the webhook is right.

def flip(data, at, bit=1):
    return data[:at] + bytes([data[at] ^ bit]) + data[at + 1:]


def whsec(key):
    return b"whsec_" + base64.b64encode(key)


def vector(number):
    found = VECTORS[number]
    return [found[part].encode() for part in ("secret", "id", "timestamp", "signature") if part in found] + [
        bytes.fromhex(found["body"])]


def standard():
    secret, name, stamp, good, body = vector(0)
    _, _, _, whole, all_bytes = vector(1)
    form_name, form_stamp, form, form_body = vector(2)
    key, now, usual = read_secret(secret), int(stamp), FIVE_MINUTES
    other = sign_standard(b"another key of the sender", name, stamp, body)
    v2a = form.split(b" ")[1]
    rows = [
        ("the published example", secret, name, stamp, good, body, now, usual, None),
        ("the published example with all 256 bytes", secret, name, stamp, whole, all_bytes, now, usual, None),
        ("the headers of the specification, signed with a secret that is not published", secret, form_name, form_stamp,
         form, form_body, int(form_stamp), usual, "Signature"),
        ("the same with our signature in front of its v2a", secret, form_name, form_stamp,
         sign_standard(key, form_name, form_stamp, form_body) + b" " + v2a, form_body, int(form_stamp), usual, None),
        # The time.
        ("as old as the tolerance", secret, name, stamp, good, body, now + 300, usual, None),
        ("a second older", secret, name, stamp, good, body, now + 301, usual, "TooOld"),
        ("as far in the future as the tolerance", secret, name, stamp, good, body, now - 300, usual, None),
        ("a second further", secret, name, stamp, good, body, now - 301, usual, "TooNew"),
        ("no tolerance", secret, name, stamp, good, body, now, 0, None),
        ("no tolerance, a second later", secret, name, stamp, good, body, now + 1, 0, "TooOld"),
        ("no tolerance, a second early", secret, name, stamp, good, body, now - 1, 0, "TooNew"),
        ("the last second there is, and the largest tolerance", secret, name, stamp, good, body, 2**64 - 1, 2**64 - 1, None),
        ("the last second there is", secret, name, stamp, good, body, 2**64 - 1, usual, "TooOld"),
        # Something is altered.
        ("another body", secret, name, stamp, good, flip(body, 9), now, usual, "Signature"),
        ("a space after the body", secret, name, stamp, good, body + b" ", now, usual, "Signature"),
        ("no body", secret, name, stamp, good, b"", now, usual, "Signature"),
        ("another id", secret, flip(name, 4), stamp, good, body, now, usual, "Signature"),
        ("another timestamp", secret, name, flip(stamp, 9), good, body, now, usual, "Signature"),
        ("another key", whsec(flip(key, 0)), name, stamp, good, body, now, usual, "Signature"),
        ("the first character of the signature is another", secret, name, stamp, flip(good, 3), body, now, usual, "Signature"),
        ("the last character of the signature is another", secret, name, stamp, flip(good, 45), body, now, usual, "Signature"),
        ("a signature without its padding", secret, name, stamp, good[:-1], body, now, usual, "Signature"),
        ("a signature and more padding", secret, name, stamp, good + b"=", body, now, usual, "Signature"),
        ("the signature in hexadecimal", secret, name, stamp,
         b"v1," + tag(key, b"%s.%s.%s" % (name, stamp, body)).hex().encode(), body, now, usual, "Signature"),
        ("the right signature under the version v2", secret, name, stamp, b"v2" + good[2:], body, now, usual, "Signature"),
        ("the right signature under the version V1", secret, name, stamp, b"V1" + good[2:], body, now, usual, "Signature"),
        # The list.
        ("only the second signature is right", secret, name, stamp, other + b" " + good, body, now, usual, None),
        ("only the first signature is right", secret, name, stamp, good + b" " + other, body, now, usual, None),
        ("only the last of four is right", secret, name, stamp, b" ".join((other, v2a, b"v1,short", good)), body, now, usual, None),
        ("the right signature twice", secret, name, stamp, good + b" " + good, body, now, usual, None),
        ("two signatures and none is right", secret, name, stamp, other + b" " + flip(good, 20), body, now, usual, "Signature"),
        ("no v1 in the list", secret, name, stamp, v2a, body, now, usual, "Signature"),
        ("an empty list", secret, name, stamp, b"", body, now, usual, "Malformed"),
        ("a space after the list", secret, name, stamp, good + b" ", body, now, usual, "Malformed"),
        ("a space before the list", secret, name, stamp, b" " + good, body, now, usual, "Malformed"),
        ("two spaces in the list", secret, name, stamp, other + b"  " + good, body, now, usual, "Malformed"),
        ("a signature without a version", secret, name, stamp, good[3:], body, now, usual, "Malformed"),
        ("an empty version", secret, name, stamp, good + b" ,abc", body, now, usual, "Malformed"),
        ("a version with nothing after it", secret, name, stamp, good + b" v1,", body, now, usual, "Malformed"),
        ("a comma in place of the space", secret, name, stamp, other + b"," + good, body, now, usual, "Signature"),
        ("a tab in place of the space", secret, name, stamp, other + b"\t" + good, body, now, usual, "Signature"),
        # The id. The third one has the same signed text as the published example.
        ("no id", secret, b"", stamp, sign_standard(key, b"", stamp, body), body, now, usual, "Id"),
        ("an id with a dot", secret, b"msg.1", stamp, sign_standard(key, b"msg.1", stamp, body), body, now, usual, "Id"),
        ("the timestamp moved into the id", secret, name + b"." + stamp, b"0", good, body, 0, usual, "Id"),
        ("an id that is only a dot", secret, b".", stamp, good, body, now, usual, "Id"),
        ("an id of one byte", secret, b"7", stamp, sign_standard(key, b"7", stamp, body), body, now, usual, None),
    ]
    # Timestamps, all rightly signed.
    for what, text, at, outcome in (
            ("the second 0", b"0", 0, None), ("no timestamp", b"", 0, "Timestamp"), ("a minus", b"-1", 0, "Timestamp"),
            ("a plus", b"+1", 0, "Timestamp"), ("a zero in front", b"01", 1, "Timestamp"), ("two zeros", b"00", 0, "Timestamp"),
            ("a fraction", b"1.5", 1, "Timestamp"), ("a space", b"1 ", 1, "Timestamp"), ("an exponent", b"1e3", 1000, "Timestamp"),
            ("the byte before the digits", b"1/", 1, "Timestamp"), ("the byte after them", b"1:", 1, "Timestamp"),
            ("2^64 - 1", b"18446744073709551615", 2**64 - 1, None), ("2^64", b"18446744073709551616", 2**64 - 1, "Timestamp"),
            ("a number of 21 digits", b"100000000000000000000", 2**64 - 1, "Timestamp"),
            ("2^64 - 1 at the second 0", b"18446744073709551615", 0, "TooNew")):
        rows.append((f"timestamp: {what}", secret, name, text, sign_standard(key, name, text, body), body, at, usual, outcome))
    # Secrets, each with what a sender with that key would send.
    long_key = bytes(range(65))
    for what, text, used, outcome in (
            ("24 bytes", whsec(long_key[:24]), long_key[:24], None), ("23 bytes", whsec(long_key[:23]), long_key[:23], "Secret"),
            ("25 bytes", whsec(long_key[:25]), long_key[:25], None), ("32 bytes", whsec(long_key[:32]), long_key[:32], None),
            ("64 bytes", whsec(long_key[:64]), long_key[:64], None), ("65 bytes", whsec(long_key), long_key, "Secret"),
            ("no secret", b"", b"", "Secret"), ("only the prefix", b"whsec_", b"", "Secret"), ("part of the prefix", b"whse", b"", "Secret"),
            ("no prefix", secret[6:], key, "Secret"), ("the prefix of a secret key", b"whsk_" + secret[6:], key, "Secret"),
            ("a prefix in capitals", b"WHSEC_" + secret[6:], key, "Secret"),
            ("a space after it", secret + b" ", key, "Secret"), ("no padding", whsec(long_key[:32]).rstrip(b"="), long_key[:32], "Secret"),
            ("the letters of base64url", b"whsec_" + b"-" * 32, b"\xfb\xef\xbe" * 8, "Secret")):
        rows.append((f"secret: {what}", text, name, stamp, sign_standard(used, name, stamp, body), body, now, usual, outcome))
    return rows


def github():
    secret, good, body = vector(3)
    return [
        ("the published example", secret, good, body, None),
        ("no body", secret, sign_github(secret, b""), b"", None),
        ("a secret of 131 bytes", b"\xaa" * 131, sign_github(b"\xaa" * 131, body), body, None),
        ("another body", secret, good, flip(body, 12), "Signature"),
        ("a line end after the body", secret, good, body + b"\n", "Signature"),
        ("another secret", secret + b" ", good, body, "Signature"),
        ("the first digit is another", secret, flip(good, 7), body, "Signature"),
        ("the last digit is another", secret, flip(good, 70), body, "Signature"),
        ("capital digits", secret, b"sha256=" + good[7:].upper(), body, "Signature"),
        ("no header", secret, b"", body, "Malformed"),
        ("only the name of the hash", secret, b"sha256=", body, "Malformed"),
        ("a digit too few", secret, good[:-1], body, "Malformed"),
        ("a digit too many", secret, good + b"0", body, "Malformed"),
        ("no name of the hash", secret, good[7:], body, "Malformed"),
        ("the old header with SHA-1", secret, b"sha1=" + hmac.new(secret, body, hashlib.sha1).hexdigest().encode(), body, "Malformed"),
        ("another name of the same length", secret, b"sha512=" + good[7:], body, "Malformed"),
        ("capitals in the name", secret, b"SHA256=" + good[7:], body, "Malformed"),
        ("an empty secret", b"", sign_github(b"", body), body, "Secret"),
    ]


def stripe():
    secret, stamp, good, body = vector(4)
    now, usual = int(stamp), FIVE_MINUTES
    time, right, v0 = good.split(b",")
    wrong, small = flip(right, 10), b"{}"
    other = b"whsec_test"

    def made(text, more=b""):
        return b"t=" + text + b"," + sign_stripe(other, text, small) + more

    return [
        ("the published example", secret, good, body, now, usual, None),
        ("as old as the tolerance", secret, good, body, now + 300, usual, None),
        ("a second older", secret, good, body, now + 301, usual, "TooOld"),
        ("as far in the future as the tolerance", secret, good, body, now - 300, usual, None),
        ("a second further", secret, good, body, now - 301, usual, "TooNew"),
        ("another body", secret, good, flip(body, 9), now, usual, "Signature"),
        ("another timestamp", secret, flip(good, 11), body, now, usual, "Signature"),
        ("another signature", secret, time + b"," + wrong, body, now, usual, "Signature"),
        ("another secret", secret + b"1", good, body, now, usual, "Signature"),
        ("an empty secret", b"", b"t=5," + sign_stripe(b"", b"5", small), small, 5, usual, "Secret"),
        ("the secret is used with its prefix", other, made(b"5"), small, 5, usual, None),
        ("only the second v1 is right", secret, b",".join((time, wrong, right)), body, now, usual, None),
        ("only the first v1 is right", secret, b",".join((time, right, wrong)), body, now, usual, None),
        ("another order", secret, b",".join((v0, right, time)), body, now, usual, None),
        ("fields for debugging", other, made(b"5", b",secret=whsec_****test,destination=we_1,payload=a25aefc6"), small, 5, usual, None),
        ("a field without an equals sign, and an empty one", other, made(b"5", b",x,"), small, 5, usual, None),
        ("only v0", secret, time + b",v0" + right[2:], body, now, usual, "Signature"),
        ("capital digits", secret, time + b",v1=" + right[3:].upper(), body, now, usual, "Signature"),
        ("a space after the comma", secret, time + b", " + right, body, now, usual, "Signature"),
        ("no signature", secret, time, body, now, usual, "Signature"),
        ("no header", secret, b"", body, now, usual, "Malformed"),
        ("no timestamp", secret, right, body, now, usual, "Malformed"),
        ("the timestamp twice", secret, time + b"," + good, body, now, usual, "Malformed"),
        ("two timestamps", other, b"t=6," + made(b"5"), small, 5, usual, "Malformed"),
        ("a capital T", secret, b"T" + good[1:], body, now, usual, "Malformed"),
        ("an empty timestamp", other, made(b""), small, 5, usual, "Timestamp"),
        ("a zero in front", other, made(b"05"), small, 5, usual, "Timestamp"),
        ("a timestamp with an equals sign", other, made(b"5=5"), small, 5, usual, "Timestamp"),
        ("2^64", other, made(b"18446744073709551616"), small, 2**64 - 1, usual, "Timestamp"),
    ]


# ---- The Rattle text

def literal(data):
    out = []
    for byte in data:
        if byte in (0x22, 0x5C):
            out.append("\\" + chr(byte))
        elif 32 <= byte < 127:
            out.append(chr(byte))
        else:
            out.append({9: "\\t", 10: "\\n", 13: "\\r"}.get(byte, f"\\x{byte:02x}"))
    return 'b"' + "".join(out) + '"'


def cases():
    lines = ["//! Generated by webhook/tests/reference.py. The secrets here are public: never use them.", "",
             "use super::{checks_github, checks_standard, checks_stripe};", "use stack_webhook::Refusal;", ""]
    groups = (("standard", standard, verify_standard, "secret, id, timestamp, signatures, body, now, tolerance, outcome"),
              ("github", github, verify_github, "secret, header, body, outcome"),
              ("stripe", stripe, verify_stripe, "secret, header, body, now, tolerance, outcome"))
    index = 0
    for group, rows, verify, title in groups:
        lines += [f"/// {title[0].upper() + title[1:]}.", f"fn {group}() -> u8 {{"]
        for name, *arguments, outcome in rows():
            found = verify(*arguments)
            if (found if isinstance(found, str) else None) != outcome:
                raise ValueError(f"{group}, {name}: the model says {found}.")
            index += 1
            result = f"Err(Refusal::{outcome})" if outcome else f"Ok({'()' if found is None else found})"
            lines += [f"    // {name[0].upper() + name[1:]}.", f"    if !checks_{group}("]
            lines += [f"        {literal(item) if isinstance(item, bytes) else item}," for item in arguments]
            lines += [f"        {result},", f"    ) {{ return {index}; }}"]
        lines += ["    0", "}", ""]
    if index > 254:
        raise ValueError("Too many cases for an exit code.")
    lines += ["pub(super) fn run() -> u8 {"]
    for group, *_ in groups:
        lines += [f"    let failed = {group}();", "    if failed != 0 {", "        return failed;", "    }"]
    return "\n".join([*lines, "    0", "}", ""]), index


def wrapped(data):
    """A list of bytes as AnTT text, in lines."""
    items, rows = [f"{byte} ∷" for byte in data] + ["[]"], ["   "]
    for item in items:
        if len(rows[-1]) + len(item) > 110:
            rows.append("   ")
        rows[-1] += " " + item
    return "\n".join(rows)[4:]


def examples():
    secret, name, stamp, good, body = vector(0)
    hub_secret, hub_good, hub_body = vector(3)
    pay_secret, pay_stamp, pay_good, pay_body = vector(4)
    opened = ("unfolding hmac Ch H0 K Maj T1 T2 add_words compress hash_padded next_word round sha256 with_next word_at "
              "Σ0 Σ1 σ0 σ1 replicate")
    lines = [
        "-- Generated by webhook/tests/reference.py. The definitions at work on the published examples. The checker",
        "-- computes both sides.", "",
        "from Rattle.stack_hmac.specs.Defs use hmac",
        "from Rattle.stack_sha256.specs.Defs use",
        "    Ch, H0, K, Maj, T1, T2, add_words, compress, hash_padded, next_word, round, sha256, with_next, word_at,",
        "    Σ0, Σ1, σ0, σ1",
        "from Rattle.stack_webhook.specs.Defs use github_text, key_of, standard_entry, stripe_field",
        "from RattleGenerated.Prelude use List, [], refl, ℕ, ◌∷◌, ◌≡◌",
        "from native.List use replicate", ""]

    def value(title, label, data):
        nonlocal lines
        lines += [f"-- {title}", f"abbrev pub {label} : List ℕ", f"{label} =", "    " + wrapped(data), ""]

    def theorem(title, label, statement):
        nonlocal lines
        lines += [f"-- {title}", f"pub {label} :", *(f"  {line}" for line in statement), opened, f"{label} = refl", ""]

    value(secret.decode(), "secret", secret)
    value(name.decode(), "id", name)
    value(stamp.decode(), "timestamp", stamp)
    value(body.decode(), "body", body)
    theorem("Standard Webhooks: " + good.decode(), "standard-example",
            ["standard_entry (key_of secret) id timestamp body ≡ (", "  " + wrapped(good) + ")"])
    value(hub_secret.decode(), "github_secret", hub_secret)
    value(hub_body.decode(), "github_body", hub_body)
    theorem("GitHub: the published header.", "github-example", ["github_text github_secret github_body ≡ (", "  " + wrapped(hub_good) + ")"])
    value(pay_secret.decode(), "stripe_secret", pay_secret)
    value(pay_stamp.decode(), "stripe_timestamp", pay_stamp)
    value("event_test_signature.json", "stripe_body", pay_body)
    theorem("Stripe: the published v1 field.", "stripe-example",
            ["stripe_field stripe_secret stripe_timestamp stripe_body ≡ (", "  " + wrapped(pay_good.split(b",")[1]) + ")"])
    return "\n".join(lines).rstrip("\n") + "\n"


def check_model():
    for number in (0, 1):
        secret, name, stamp, good, body = vector(number)
        if sign_standard(read_secret(secret), name, stamp, body) != good:
            raise ValueError(f"Example {number} of Standard Webhooks does not pass.")
    secret, good, body = vector(3)
    if sign_github(secret, body) != good:
        raise ValueError("The example of GitHub does not pass.")
    secret, stamp, good, body = vector(4)
    if good.split(b",")[:2] != [b"t=" + stamp, sign_stripe(secret, stamp, body)]:
        raise ValueError("The example of Stripe does not pass.")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", choices=("cases", "examples"), help="print the Rattle test cases or lemmas/Examples.antt")
    options = cli.parse_args()
    check_model()
    text, count = cases()
    if options.emit:
        print(text if options.emit == "cases" else examples(), end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != text:
        cli.error("stale webhook cases. Review the output of --emit cases")
    if (HERE.parent / "lemmas/Examples.antt").read_text(encoding="utf-8") != examples():
        cli.error("stale webhook examples. Review the output of --emit examples")
    print(f"Checked 4 published signatures and {count} generated cases. All are current.")


if __name__ == "__main__":
    main()
