"""Check RFC 9180, appendix A.2, against an independent model and generate the Rattle cases.

The model is plain Python. X25519 adds points of the curve with the chord and tangent formulas, and
HKDF comes from Python's hmac. ChaCha20-Poly1305 works on big integers and joins its input in memory.
The published values below are those of appendices A.2.1 (base mode) and A.2.2 (PSK mode).
"""

import argparse
import hashlib
import hmac
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
P = 2**255 - 19
A = 486662
FIRST = 5  # cases up to this one live in main.rt

BASE = {
    "info": "4f6465206f6e2061204772656369616e2055726e",
    "ikmE": "909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b",
    "pkEm": "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
    "skEm": "f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600",
    "ikmR": "1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df",
    "pkRm": "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a",
    "skRm": "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb",
    "enc": "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
    "shared_secret": "0bbe78490412b4bbea4812666f7916932b828bba79942424abb65244930d69a7",
    "key_schedule_context": ("00431df6cd95e11ff49d7013563baf7f11588c75a6611ee2a4404a49306ae4cfc5b69c5718a60cc5"
                             "876c358d3f7fc31ddb598503f67be58ea1e798c0bb19eb9796"),
    "secret": "5b9cd775e64b437a2335cf499361b2e0d5e444d5cb41a8a53336d8fe402282c6",
    "key": "ad2744de8e17f4ebba575b3f5f5a8fa1f69c2a07f6e7500bc60ca6e3e3ec1c91",
    "base_nonce": "5c4d98150661b848853b547f",
    "exporter_secret": "a3b010d4994890e2c6968a36f64470d3c824c8f5029942feb11e7a74b2921922",
}
BASE_MESSAGES = (
    (0, "436f756e742d30", "5c4d98150661b848853b547f",
     "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28"),
    (1, "436f756e742d31", "5c4d98150661b848853b547e",
     "6b53c051e4199c518de79594e1c4ab18b96f081549d45ce015be002090bb119e85285337cc95ba5f59992dc98c"),
    (2, "436f756e742d32", "5c4d98150661b848853b547d",
     "71146bd6795ccc9c49ce25dda112a48f202ad220559502cef1f34271e0cb4b02b4f10ecac6f48c32f878fae86b"),
    (4, "436f756e742d34", "5c4d98150661b848853b547b",
     "63357a2aa291f5a4e5f27db6baa2af8cf77427c7c1a909e0b37214dd47db122bb153495ff0b02e9e54a50dbe16"),
    (255, "436f756e742d323535", "5c4d98150661b848853b5480",
     "18ab939d63ddec9f6ac2b60d61d36a7375d2070c9b683861110757062c52b8880a5f6b3936da9cd6c23ef2a95c"),
    (256, "436f756e742d323536", "5c4d98150661b848853b557f",
     "7a4a13e9ef23978e2c520fd4d2e757514ae160cd0cd05e556ef692370ca53076214c0c40d4c728d6ed9e727a5b"),
)
BASE_EXPORTS = (
    ("", "4bbd6243b8bb54cec311fac9df81841b6fd61f56538a775e7c80a9f40160606e"),
    ("00", "8c1df14732580e5501b00f82b10a1647b40713191b7c1240ac80e2b68808ba69"),
    ("54657374436f6e74657874", "5acb09211139c43b3090489a9da433e8a30ee7188ba8b0a9a1ccf0c229283e53"),
)
PSK = {
    "info": "4f6465206f6e2061204772656369616e2055726e",
    "ikmE": "35706a0b09fb26fb45c39c2f5079c709c7cf98e43afa973f14d88ece7e29c2e3",
    "pkEm": "2261299c3f40a9afc133b969a97f05e95be2c514e54f3de26cbe5644ac735b04",
    "skEm": "0c35fdf49df7aa01cd330049332c40411ebba36e0c718ebc3edf5845795f6321",
    "ikmR": "26b923eade72941c8a85b09986cdfa3f1296852261adedc52d58d2930269812b",
    "pkRm": "13640af826b722fc04feaa4de2f28fbd5ecc03623b317834e7ff4120dbe73062",
    "skRm": "77d114e0212be51cb1d76fa99dd41cfd4d0166b08caa09074430a6c59ef17879",
    "psk": "0247fd33b913760fa1fa51e1892d9f307fbe65eb171e8132c2af18555a738b82",
    "psk_id": "456e6e796e20447572696e206172616e204d6f726961",
    "enc": "2261299c3f40a9afc133b969a97f05e95be2c514e54f3de26cbe5644ac735b04",
    "shared_secret": "4be079c5e77779d0215b3f689595d59e3e9b0455d55662d1f3666ec606e50ea7",
    "key_schedule_context": ("016870c4c76ca38ae43efbec0f2377d109499d7ce73f4a9e1ec37f21d3d063b97cb69c5718a60cc5"
                             "876c358d3f7fc31ddb598503f67be58ea1e798c0bb19eb9796"),
    "secret": "16974354c497c9bd24c000ceed693779b604f1944975b18c442d373663f4a8cc",
    "key": "600d2fdb0313a7e5c86a9ce9221cd95bed069862421744cfb4ab9d7203a9c019",
    "base_nonce": "112e0465562045b7368653e7",
    "exporter_secret": "73b506dc8b6b4269027f80b0362def5cbb57ee50eed0c2873dac9181f453c5ac",
}
PSK_MESSAGES = (
    (0, "436f756e742d30", "112e0465562045b7368653e7",
     "4a177f9c0d6f15cfdf533fb65bf84aecdc6ab16b8b85b4cf65a370e07fc1d78d28fb073214525276f4a89608ff"),
    (1, "436f756e742d31", "112e0465562045b7368653e6",
     "5c3cabae2f0b3e124d8d864c116fd8f20f3f56fda988c3573b40b09997fd6c769e77c8eda6cda4f947f5b704a8"),
    (2, "436f756e742d32", "112e0465562045b7368653e5",
     "14958900b44bdae9cbe5a528bf933c5c990dbb8e282e6e495adf8205d19da9eb270e3a6f1e0613ab7e757962a4"),
    (4, "436f756e742d34", "112e0465562045b7368653e3",
     "c2a7bc09ddb853cf2effb6e8d058e346f7fe0fb3476528c80db6b698415c5f8c50b68a9a355609e96d2117f8d3"),
    (255, "436f756e742d323535", "112e0465562045b736865318",
     "2414d0788e4bc39a59a26d7bd5d78e111c317d44c37bd5a4c2a1235f2ddc2085c487d406490e75210c958724a7"),
    (256, "436f756e742d323536", "112e0465562045b7368652e7",
     "c567ae1c3f0f75abe1dd9e4532b422600ed4a6e5b9484dafb1e43ab9f5fd662b28c00e2e81d3cde955dae7e218"),
)
PSK_EXPORTS = (
    ("", "813c1bfc516c99076ae0f466671f0ba5ff244a41699f7b2417e4c59d46d39f40"),
    ("00", "2745cf3d5bb65c333658732954ee7af49eb895ce77f8022873a62a13c94cb4e1"),
    ("54657374436f6e74657874", "ad40e3ae14f21c99bfdebc20ae14ab86f4ca2dc9a4799d200f43a25f99fa78ae"),
)
PT = '4265617574792069732074727574682c20747275746820626561757479'


# The cryptographic parts.

def x25519(scalar, u):
    """RFC 7748, section 5, by adding points of B y^2 = x^3 + A x^2 + x, with B so that (u, 1) is on it."""
    k = int.from_bytes(scalar, "little") % 2**254 // 8 * 8 + 2**254
    x = int.from_bytes(u, "little") % 2**255 % P
    b = (x**3 + A * x * x + x) % P
    if b == 0:
        return bytes(32)

    def add(p, q):
        if p is None:
            return q
        if q is None:
            return p
        if p[0] != q[0]:
            slope = (q[1] - p[1]) * pow(q[0] - p[0], -1, P)
        elif (p[1] + q[1]) % P == 0:
            return None
        else:
            slope = (3 * p[0] ** 2 + 2 * A * p[0] + 1) * pow(2 * b * p[1], -1, P)
        third = (b * slope * slope - A - p[0] - q[0]) % P
        return third, (slope * (p[0] - third) - p[1]) % P

    total, power = None, (x, 1)
    while k:
        if k & 1:
            total = add(total, power)
        power = add(power, power)
        k >>= 1
    return (total[0] if total else 0).to_bytes(32, "little")


def public_key(secret):
    return x25519(secret, bytes([9]) + bytes(31))


def chacha20_block(key, counter, nonce):
    def rotate(value, bits):
        return (value << bits | value >> 32 - bits) & 0xFFFFFFFF

    raw = b"expand 32-byte k" + key + counter.to_bytes(4, "little") + nonce
    first = [int.from_bytes(raw[i:i + 4], "little") for i in range(0, 64, 4)]
    s = list(first)
    columns = [(i, 4 + i, 8 + i, 12 + i) for i in range(4)]
    diagonals = [(i, 4 + (i + 1) % 4, 8 + (i + 2) % 4, 12 + (i + 3) % 4) for i in range(4)]
    for a, b, c, d in (columns + diagonals) * 10:
        s[a] = s[a] + s[b] & 0xFFFFFFFF
        s[d] = rotate(s[d] ^ s[a], 16)
        s[c] = s[c] + s[d] & 0xFFFFFFFF
        s[b] = rotate(s[b] ^ s[c], 12)
        s[a] = s[a] + s[b] & 0xFFFFFFFF
        s[d] = rotate(s[d] ^ s[a], 8)
        s[c] = s[c] + s[d] & 0xFFFFFFFF
        s[b] = rotate(s[b] ^ s[c], 7)
    return b"".join((x + y & 0xFFFFFFFF).to_bytes(4, "little") for x, y in zip(s, first))


def crypt(key, nonce, text):
    stream = b"".join(chacha20_block(key, 1 + i, nonce) for i in range(-(-len(text) // 64)))
    return bytes(x ^ y for x, y in zip(text, stream))


def aead_tag(key, nonce, aad, sent):
    def pad(part):
        return part + bytes(-len(part) % 16)

    one_time = chacha20_block(key, 0, nonce)[:32]
    joined = pad(aad) + pad(sent) + len(aad).to_bytes(8, "little") + len(sent).to_bytes(8, "little")
    r = int.from_bytes(one_time[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    total = 0
    for i in range(0, len(joined), 16):
        total = (total + int.from_bytes(joined[i:i + 16] + b"\x01", "little")) * r % (2**130 - 5)
    return ((total + int.from_bytes(one_time[16:], "little")) % 2**128).to_bytes(16, "little")


def extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def expand(prk, info, size):
    out, block = b"", b""
    for counter in range(1, -(-size // 32) + 1):
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
    return out[:size]


# RFC 9180. A refusal is None.

KEM = b"KEM" + bytes.fromhex("0020")
HPKE = b"HPKE" + bytes.fromhex("002000010003")


def labeled_extract(suite, salt, label, ikm):
    return extract(salt, b"HPKE-v1" + suite + label + ikm)


def labeled_expand(suite, prk, label, info, size):
    return expand(prk, size.to_bytes(2, "big") + b"HPKE-v1" + suite + label + info, size)


def derive_key_pair(ikm):
    secret = labeled_expand(KEM, labeled_extract(KEM, b"", b"dkp_prk", ikm), b"sk", b"", 32)
    return secret, public_key(secret)


def shared_secret(dh, enc, recipient):
    if dh == bytes(32):
        return None
    return labeled_expand(KEM, labeled_extract(KEM, b"", b"eae_prk", dh), b"shared_secret", enc + recipient, 32)


def encap(ephemeral, recipient):
    enc = public_key(ephemeral)
    return shared_secret(x25519(ephemeral, recipient), enc, recipient), enc


def decap(enc, secret):
    return shared_secret(x25519(secret, enc), enc, public_key(secret))


class Context:
    def __init__(self, shared, info, psk=None, psk_id=None):
        mode = 0 if psk is None else 1
        self.around = (bytes([mode]) + labeled_extract(HPKE, b"", b"psk_id_hash", psk_id or b"")
                       + labeled_extract(HPKE, b"", b"info_hash", info))
        self.secret = labeled_extract(HPKE, shared, b"secret", psk or b"")
        self.key = labeled_expand(HPKE, self.secret, b"key", self.around, 32)
        self.base_nonce = labeled_expand(HPKE, self.secret, b"base_nonce", self.around, 12)
        self.exporter_secret = labeled_expand(HPKE, self.secret, b"exp", self.around, 32)

    def nonce(self, seq):
        return (int.from_bytes(self.base_nonce, "big") ^ seq).to_bytes(12, "big")

    def seal(self, seq, aad, text):
        sent = crypt(self.key, self.nonce(seq), text)
        return sent + aead_tag(self.key, self.nonce(seq), aad, sent)

    def open(self, seq, aad, sealed):
        sent, tag = sealed[:-16], sealed[-16:]
        if aead_tag(self.key, self.nonce(seq), aad, sent) != tag:
            return None
        return crypt(self.key, self.nonce(seq), sent)

    def export(self, exporter_context, size):
        return labeled_expand(HPKE, self.exporter_secret, b"sec", exporter_context, size)


def expect(what, got, wanted):
    if got != wanted:
        raise ValueError(f"The model differs from appendix A.2: {what}.")


def check_appendix(setup, messages, exports):
    """Every value that appendix A.2 prints for one mode."""
    v = {name: bytes.fromhex(value) for name, value in setup.items()}
    expect("the ephemeral pair", derive_key_pair(v["ikmE"]), (v["skEm"], v["pkEm"]))
    expect("the recipient's pair", derive_key_pair(v["ikmR"]), (v["skRm"], v["pkRm"]))
    expect("Encap", encap(v["skEm"], v["pkRm"]), (v["shared_secret"], v["enc"]))
    expect("Decap", decap(v["enc"], v["skRm"]), v["shared_secret"])
    context = Context(v["shared_secret"], v["info"], v.get("psk"), v.get("psk_id"))
    expect("key_schedule_context", context.around, v["key_schedule_context"])
    for name in ("secret", "key", "base_nonce", "exporter_secret"):
        expect(name, getattr(context, name), v[name])
    for seq, aad, nonce, ct in messages:
        aad, ct = bytes.fromhex(aad), bytes.fromhex(ct)
        expect(f"nonce {seq}", context.nonce(seq), bytes.fromhex(nonce))
        expect(f"message {seq}", context.seal(seq, aad, bytes.fromhex(PT)), ct)
        expect(f"opening {seq}", context.open(seq, aad, ct), bytes.fromhex(PT))
    for exporter_context, value in exports:
        expect("an export", context.export(bytes.fromhex(exporter_context), 32), bytes.fromhex(value))


def check_lemmas():
    """The lists in lemmas/Vectors.antt that are named after a value of appendix A.2.1."""
    text = (HERE / "../lemmas/Vectors.antt").read_text(encoding="utf-8")
    named = {name: bytes(int(n) for n in re.findall(r"\d+", body))
             for name, body in re.findall(r"^rfc_(\w+) =\n((?: .*\n)+)", text, re.M)}
    wanted = {name: bytes.fromhex(BASE[name]) for name in
              ("info", "skEm", "pkRm", "skRm", "enc", "shared_secret", "key", "base_nonce", "exporter_secret",
               "ikmE")}
    wanted |= {"pt": bytes.fromhex(PT), "exported": bytes.fromhex(BASE_EXPORTS[2][1]),
               "exporter_context": bytes.fromhex(BASE_EXPORTS[2][0]),
               "dh": x25519(bytes.fromhex(BASE["skEm"]), bytes.fromhex(BASE["pkRm"]))}
    for seq, aad, _, ct in BASE_MESSAGES:
        if seq in (0, 256):
            wanted |= {f"aad_{seq}": bytes.fromhex(aad), f"ct_{seq}": bytes.fromhex(ct)}
    if named != wanted:
        raise ValueError("lemmas/Vectors.antt does not hold the values of appendix A.2.1.")


# The generated cases.

def pattern(size, start):
    return bytes((start + 73 * i) % 256 for i in range(size))


def literal(data, indent):
    """An array literal, wrapped at sixteen bytes a line."""
    rows = [", ".join(f"{byte:#04x}" for byte in data[i:i + 16]) for i in range(0, len(data), 16)]
    if len(rows) < 2:
        return "[" + "".join(rows) + "]"
    return "[\n" + "".join(f"{' ' * indent}    {row},\n" for row in rows) + " " * indent + "]"


def vectors():
    lines = [f"//! Generated by hpke/tests/reference.py. Cases 1 to {FIRST} live in main.rt. The keys are public:",
             "//! never use them.", "",
             "use super::{check_export, check_message, check_pair, check_setup, check_shot, Setup};", "",
             "/// The text of every message of appendix A.2.",
             f"pub(super) const TEXT: [u8; 29] = {literal(bytes.fromhex(PT), 0)};", ""]
    for name, setup in (("BASE", BASE), ("PSK", PSK)):
        number = 1 if name == "BASE" else 2
        lines += [f"/// Appendix A.2.{number}.", f"pub(super) const {name}: Setup = Setup {{"]
        for field, key in (("ephemeral", "skEm"), ("secret", "skRm"), ("recipient", "pkRm"), ("enc", "enc")):
            lines.append(f"    {field}: {literal(bytes.fromhex(setup[key]), 4)},")
        lines += ["};", ""]
    lines += ["pub(super) fn run() -> u8 {"]
    index = FIRST

    def case(note, function, *arguments):
        nonlocal index
        index += 1
        lines.append(f"    // {note}")
        lines.append(f"    if !{function}(")
        for argument in arguments:
            text = f"&{literal(argument, 8)}" if isinstance(argument, bytes) else str(argument)
            lines.append(f"        {text},")
        lines.append(f"    ) {{ return {index}; }}")

    for number, name, setup, messages, exports in ((1, "BASE", BASE, BASE_MESSAGES, BASE_EXPORTS),
                                                   (2, "PSK", PSK, PSK_MESSAGES, PSK_EXPORTS)):
        v = {key: bytes.fromhex(value) for key, value in setup.items()}
        psk, psk_id = v.get("psk", b""), v.get("psk_id", b"")
        where = f"Appendix A.2.{number}"
        case(f"{where}: the ephemeral key pair.", "check_pair", v["ikmE"], v["skEm"], v["pkEm"])
        case(f"{where}: the recipient's key pair.", "check_pair", v["ikmR"], v["skRm"], v["pkRm"])
        case(f"{where}: enc.", "check_setup", f"&{name}", v["info"], psk, psk_id)
        for seq, aad, _, ct in messages:
            case(f"{where}: sequence number {seq}.", "check_message", f"&{name}", v["info"], psk, psk_id, seq,
                 bytes.fromhex(aad), ct_bytes := bytes.fromhex(ct))
            assert len(ct_bytes) == 45
        for exporter_context, value in exports:
            case(f"{where}: an exported value.", "check_export", f"&{name}", v["info"], psk, psk_id,
                 bytes.fromhex(exporter_context), bytes.fromhex(value))
    # Values of the model alone: texts around the ends of blocks, and exports of other lengths.
    for name, setup in (("BASE", BASE), ("PSK", PSK)):
        v = {key: bytes.fromhex(value) for key, value in setup.items()}
        for size in (0, 1, 16, 63, 64, 65, 200):
            info, aad, text = pattern(size % 7 * 11, 5), pattern(size % 5 * 9, 7), pattern(size, 11)
            psk, psk_id = (pattern(32 + size, 13), pattern(1 + size % 9, 17)) if name == "PSK" else (b"", b"")
            shared, _ = encap(v["skEm"], v["pkRm"])
            context = Context(shared, info, psk or None, psk_id or None)
            case(f"The model: one message of {size} bytes.", "check_shot", f"&{name}", info, psk, psk_id, aad,
                 text, context.seal(0, aad, text))
        psk, psk_id = (v.get("psk", b""), v.get("psk_id", b""))
        for size in (0, 1, 31, 33, 64, 100):
            context = Context(encap(v["skEm"], v["pkRm"])[0], v["info"], v.get("psk"), v.get("psk_id"))
            case(f"The model: {size} exported bytes.", "check_export", f"&{name}", v["info"], psk, psk_id,
                 pattern(size, 19), context.export(pattern(size, 19), size))
    if index > 255:
        raise ValueError("A process exit code holds at most 255 cases.")
    return "\n".join([*lines, "    0", "}", ""])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the expected Rattle test cases")
    emit = cli.parse_args().emit
    check_appendix(BASE, BASE_MESSAGES, BASE_EXPORTS)
    check_appendix(PSK, PSK_MESSAGES, PSK_EXPORTS)
    if emit:
        print(vectors(), end="")
        return
    check_lemmas()
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != vectors():
        cli.error("stale HPKE cases. Review the output of --emit")
    print(f"Checked {len(BASE_MESSAGES) + len(PSK_MESSAGES)} messages and {len(BASE_EXPORTS) + len(PSK_EXPORTS)} "
          "exports of RFC 9180, appendix A.2, with their key schedules, and that the Rattle cases are current.")


if __name__ == "__main__":
    main()
