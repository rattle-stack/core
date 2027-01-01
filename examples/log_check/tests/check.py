"""Run the built log_check and compare its exit code and message with what is expected.

check.py PROGRAM                      a real entry of sum.golang.org, logs made here, and altered ones
check.py PROGRAM --large              also an entry of 256 MiB
check.py PROGRAM --skip-closed-input  without the run that has no standard input, for emulators

The proof covers every input. This covers what the proof takes as given: the compiler's output on a real
Linux, and that the definition is the format that people use. The model of a proof file is below. Keys,
checkpoints and trees are those of checkpoint/tests/reference.py.
"""
import argparse
import base64
import hashlib
import importlib.util
import os
import re
import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORE = HERE.parents[2]
spec = importlib.util.spec_from_file_location("checkpoint_reference", CORE / "checkpoint/tests/reference.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)
merkle = model.merkle

RIGHT, NOT_THERE, USAGE, NOT_READ, NO_KEY, NO_PROOF, NOT_SIGNED = range(7)
MESSAGES = {
    RIGHT: b"",
    NOT_THERE: b"The proof does not show that this entry is in the log.\n",
    USAGE: b"Usage: log_check KEY ORIGIN PROOF_TEXT < entry\n",
    NOT_READ: b"The entry could not be read.\n",
    NO_KEY: b"The first argument is not an Ed25519 verifier key.\n",
    NO_PROOF: b"The third argument is not a proof file.\n",
    NOT_SIGNED: b"The key did not sign the checkpoint in the proof file for a log with this origin.\n",
}
HEADER = b"c2sp.org/tlog-proof@v1\n"
KEY = model.key_text(model.NAME, model.TEST_SEED)
OTHER_KEY = model.key_text(model.NAME, model.OTHER_SEED)
ORIGIN = b"log.example/one"
ENTRIES = [b"entry %d" % i for i in range(7)]

count = 0


# ---- The model

def parse_proof(text):
    """Index, path and signed checkpoint, or None. The text may lack its last newline."""
    if not text.endswith(b"\n"):
        text += b"\n"
    front, empty, note = text.partition(b"\n\n")
    lines = front.split(b"\n")
    if not empty or lines.pop(0) != HEADER[:-1]:
        return None
    if lines and lines[0].startswith(b"extra "):
        if model.unbase64(lines.pop(0)[6:]) is None:
            return None
    found = re.fullmatch(rb"index (0|[1-9][0-9]*)", lines.pop(0)) if lines else None
    if found is None or int(found[1]) >= 2**64 or len(lines) > 64:
        return None
    hashes = [model.unbase64(line) for line in lines]
    if any(one is None or len(one) != 32 for one in hashes):
        return None
    return int(found[1]), b"".join(hashes), note


def verdict(key_text, origin, text, entry):
    """The exit code that the program should give."""
    key = model.parse_key(key_text)
    if key is None:
        return NO_KEY
    proof = parse_proof(text)
    if proof is None:
        return NO_PROOF
    index, path, note = proof
    signed = model.open_note(key, note)
    found = None if signed is None else model.parse_checkpoint(signed)
    if found is None or found[0] != origin:
        return NOT_SIGNED
    return RIGHT if merkle.inclusion(merkle.leaf(entry), index, found[1], path, found[2]) else NOT_THERE


# ---- Making proof files

def proof_file(index, path, note, extra=None):
    """`path` is the hashes one after the other. A piece of a hash at its end gets a line too."""
    lines = b"" if extra is None else b"extra " + base64.b64encode(extra) + b"\n"
    lines += b"index %d\n" % index
    for at in range(0, len(path), 32):
        lines += base64.b64encode(path[at:at + 32]) + b"\n"
    return HEADER + lines + b"\n" + note


def checkpoint(size, root, origin=ORIGIN, more=b""):
    text = b"%s\n%d\n%s\n%s" % (origin, size, base64.b64encode(root), more)
    return text + b"\n" + model.signed(text)


def proof_of(entries, index, extra=None):
    """The proof file of an honest log with these entries."""
    return proof_file(index, b"".join(merkle.path(index, entries)), checkpoint(len(entries), merkle.mth(entries)), extra)


# ---- Running

def expect(what, done, code):
    global count
    count += 1
    got = (done.returncode, done.stdout, done.stderr)
    if got != (code, b"", MESSAGES[code]):
        raise SystemExit(f"{what}: expected exit {code}, got exit {got[0]} with the output {got[1]!r} and the "
                         f"message {got[2]!r}")


def run(program, arguments, entry):
    """Give the program a file with this entry as its standard input."""
    with tempfile.TemporaryFile() as file:
        file.write(entry)
        file.seek(0)
        return subprocess.run([program, *arguments], stdin=file, capture_output=True, timeout=120)


def check(program, what, arguments, entry, code):
    """The expected code is written down by hand, and the model has to agree."""
    found = verdict(*arguments, entry)
    if found != code:
        raise SystemExit(f"{what}: expected exit {code}, but the model says {found}")
    expect(what, run(program, arguments, entry), code)


# ---- Cases

def real_cases(program, folder):
    """The record of rsc.io/quote v1.5.2 in sum.golang.org. Go's server gives no proof files, so this makes one
    from the index, the hashes and the signed checkpoint that were fetched."""
    index, path, note, record = model.GO["index"], model.GO_PATH, model.GO_NOTE, model.GO_RECORD
    text = proof_file(index, path, note)
    go = [model.GO_KEY, model.GO_ORIGIN, text]
    check(program, "sum.golang.org", go, record, RIGHT)
    check(program, "sum.golang.org, without the last newline", [*go[:2], text[:-1]], record, RIGHT)
    check(program, "sum.golang.org, another hash in the record", go, model.swap(record, b"h1:w5", b"h1:w6"), NOT_THERE)
    check(program, "sum.golang.org, no newline after the record", go, record[:-1], NOT_THERE)
    check(program, "sum.golang.org, the next index", [*go[:2], proof_file(index + 1, path, note)], record, NOT_THERE)
    check(program, "sum.golang.org, a path without its last hash", [*go[:2], proof_file(index, path[:-32], note)],
          record, NOT_THERE)
    for bit in range(0, 8 * len(path), 217):
        check(program, f"sum.golang.org, bit {bit} of the path changed",
              [*go[:2], proof_file(index, model.ed25519.flip(path, bit), note)], record, NOT_THERE)
    check(program, "sum.golang.org, another size", [*go[:2], model.swap(text, b"\n75511278\n", b"\n75511279\n")], record,
          NOT_SIGNED)
    check(program, "sum.golang.org, its key name as origin", [go[0], b"sum.golang.org", text], record, NOT_SIGNED)
    check(program, "sum.golang.org, our key", [KEY, *go[1:]], record, NOT_SIGNED)
    # As in the README: the shell drops the newline at the end of each file.
    for name, data in (("log.key", go[0] + b"\n"), ("entry.tlog-proof", text), ("entry", record)):
        (folder / name).write_bytes(data)
    line = '"$0" "$(cat log.key)" "go.sum database tree" "$(cat entry.tlog-proof)" < entry'
    expect("sum.golang.org, through the shell",
           subprocess.run(["sh", "-c", line, program], cwd=folder, capture_output=True, timeout=120), RIGHT)


def library_cases(program):
    """The entries, notes and keys of the library's own tests."""
    for title, key, origin, note, entry, index, path, right in model.entry_cases():
        arguments = [key, origin, proof_file(index, path, note)]
        code = verdict(*arguments, entry)
        if (code == RIGHT) != right:
            raise SystemExit(f"{title}: the two models differ")
        expect(title, run(program, arguments, entry), code)
    for title, key, note, _ in model.note_cases():
        arguments = [key, b"One line.", proof_file(0, b"", note)]
        code = verdict(*arguments, b"")
        expect(f"a note: {title}", run(program, arguments, b""), code)
    text = proof_of(ENTRIES, 3)
    for title, key, right in model.key_cases():
        code = verdict(key, ORIGIN, text, ENTRIES[3])
        if (code == NO_KEY) == right:
            raise SystemExit(f"{title}: the two models differ")
        expect(f"a key: {title}", run(program, [key, ORIGIN, text], ENTRIES[3]), code)


def format_cases(program):
    """The lines before the checkpoint."""
    good = proof_of(ENTRIES, 3)
    path = b"".join(merkle.path(3, ENTRIES))
    lines = [base64.b64encode(path[at:at + 32]) + b"\n" for at in range(0, len(path), 32)]
    note = good.split(b"\n\n", 1)[1]

    def put(what, text, code):
        check(program, what, [KEY, ORIGIN, text], ENTRIES[3], code)

    put("a proof", good, RIGHT)
    put("no last newline", good[:-1], RIGHT)
    put("two newlines at the end", good + b"\n", NOT_SIGNED)
    put("extra data", proof_of(ENTRIES, 3, b"some data"), RIGHT)
    put("extra data of 50000 bytes", proof_of(ENTRIES, 3, bytes(range(250)) * 200), RIGHT)
    put("an extra line with no data", proof_of(ENTRIES, 3, b""), RIGHT)
    put("an extra line with no space", good.replace(b"index", b"extra\nindex", 1), NO_PROOF)
    put("extra data that is not Base64", good.replace(b"index", b"extra a_b=\nindex", 1), NO_PROOF)
    put("extra data without padding", good.replace(b"index", b"extra YQ\nindex", 1), NO_PROOF)
    put("extra data with a loose end", good.replace(b"index", b"extra YR==\nindex", 1), NO_PROOF)
    put("two extra lines", good.replace(b"index", b"extra YQ==\nextra YQ==\nindex", 1), NO_PROOF)
    put("the extra line after the index", good.replace(b"index 3\n", b"index 3\nextra YQ==\n", 1), NO_PROOF)
    put("only an extra line", HEADER + b"extra YQ==", NO_PROOF)
    put("an extra line that does not end", HEADER + b"extra ", NO_PROOF)
    put("empty", b"", NO_PROOF)
    put("a newline", b"\n", NO_PROOF)
    put("only the header", HEADER, NO_PROOF)
    put("no header", good[len(HEADER):], NO_PROOF)
    put("another version", good.replace(b"@v1", b"@v2", 1), NO_PROOF)
    put("a space after the header", good.replace(b"@v1", b"@v1 ", 1), NO_PROOF)
    put("a byte before the header", b" " + good, NO_PROOF)
    put("CRLF", good.replace(b"\n", b"\r\n"), NO_PROOF)
    put("no index line", good.replace(b"index 3\n", b"", 1), NO_PROOF)
    for index, code in ((b"", NO_PROOF), (b"03", NO_PROOF), (b"00", NO_PROOF), (b"+3", NO_PROOF), (b"-3", NO_PROOF),
                        (b"3 ", NO_PROOF), (b" 3", NO_PROOF), (b"3a", NO_PROOF), (b"0x3", NO_PROOF), (b"/", NO_PROOF),
                        (b":", NO_PROOF), (b"0", NOT_THERE), (b"2", NOT_THERE), (b"7", NOT_THERE), (b"11", NOT_THERE),
                        (b"%d" % (2**64 - 1), NOT_THERE), (b"%d" % 2**64, NO_PROOF), (b"%d" % (2**64 + 3), NO_PROOF),
                        (b"%d" % (10 * 2**64 + 3), NO_PROOF)):
        put(f"the index {index!r}", good.replace(b"index 3\n", b"index " + index + b"\n", 1), code)
    put("no empty line", good.replace(b"\n\n", b"\n", 1), NO_PROOF)
    put("two empty lines", good.replace(b"\n\n", b"\n\n\n", 1), NOT_SIGNED)
    put("nothing after the empty line", good.split(b"\n\n", 1)[0] + b"\n\n", NOT_SIGNED)
    put("nothing after the hashes", good.split(b"\n\n", 1)[0] + b"\n", NO_PROOF)
    front = HEADER + b"index 3\n"
    put("no hashes", front + b"\n" + note, NOT_THERE)
    put("the hashes the other way round", front + b"".join(reversed(lines)) + b"\n" + note, NOT_THERE)
    put("a hash twice", front + lines[0] + b"".join(lines) + b"\n" + note, NOT_THERE)
    put("a hash left out", front + b"".join(lines[1:]) + b"\n" + note, NOT_THERE)
    for what, line in (("of 31 bytes", base64.b64encode(path[:31])), ("of 33 bytes", base64.b64encode(path[:33])),
                       ("without padding", lines[0].rstrip(b"=\n")), ("with a loose end", model.loose(lines[0][:-1])),
                       ("with a space", lines[0][:-1] + b" "), ("in hex", path[:32].hex().encode()),
                       ("of 64 bytes", base64.b64encode(path[:64]))):
        put(f"a hash {what}", front + line + b"\n" + b"".join(lines[1:]) + b"\n" + note, NO_PROOF)
    put("a long text that is no proof file", b"A" * 131071, NO_PROOF)
    # The largest text that Linux takes in one argument, with a newline at its end and without one.
    for end in (b"\n", b""):
        room = 131071 - len(proof_file(3, path, note, b"")) + 1 - len(end)
        full = HEADER + b"extra " + b"A" * (room // 4 * 4) + b"\n" + good[len(HEADER):-1] + end
        put(f"a proof file of {len(full)} bytes", full, RIGHT)
    for arguments in ([], [KEY], [KEY, ORIGIN], [KEY, ORIGIN, good, b"more"]):
        expect(f"{len(arguments)} arguments", run(program, arguments, ENTRIES[3]), USAGE)
    # Change, leave out or repeat each part.
    for place in range(len(good)):
        changed = good[:place] + bytes([good[place] ^ 1]) + good[place + 1:]
        code = verdict(KEY, ORIGIN, changed, ENTRIES[3])
        if code == RIGHT:
            raise SystemExit(f"The model accepts the file with byte {place} changed")
        expect(f"byte {place} of the file changed", run(program, [KEY, ORIGIN, changed], ENTRIES[3]), code)
    whole = good.splitlines(keepends=True)
    for at in range(len(whole)):
        for what, pieces in (("left out", whole[:at] + whole[at + 1:]), ("twice", whole[:at + 1] + whole[at:])):
            text = b"".join(pieces)
            expect(f"line {at} {what}", run(program, [KEY, ORIGIN, text], ENTRIES[3]),
                   verdict(KEY, ORIGIN, text, ENTRIES[3]))


def log_cases(program):
    for size in (*range(1, 10), 16, 17):
        entries = [b"entry %d" % i for i in range(size)]
        for index in range(size):
            text = proof_of(entries, index)
            check(program, f"entry {index} of {size}", [KEY, ORIGIN, text], entries[index], RIGHT)
            check(program, f"entry {index} of {size}, for another", [KEY, ORIGIN, text], b"entry %d" % (index + 1),
                  NOT_THERE)
    text = proof_of(ENTRIES, 3)
    check(program, "another key", [OTHER_KEY, ORIGIN, text], ENTRIES[3], NOT_SIGNED)
    check(program, "another origin", [KEY, b"log.example/two", text], ENTRIES[3], NOT_SIGNED)
    check(program, "no origin", [KEY, b"", text], ENTRIES[3], NOT_SIGNED)
    check(program, "no key", [b"", ORIGIN, text], ENTRIES[3], NO_KEY)
    # A signature that is not checked is ignored, as long as its line is well formed.
    more = text + model.line(b"witness.example", b"abcd", bytes(64))
    check(program, "a wrong signature of a witness", [KEY, ORIGIN, more], ENTRIES[3], RIGHT)
    # What an inner node is the hash of must not pass as an entry.
    left, right = merkle.mth(ENTRIES[:2]), merkle.mth(ENTRIES[2:4])
    for what, entry in (("with its first byte", b"\1" + left + right), ("without it", left + right)):
        check(program, f"an inner node as an entry, {what}",
              [KEY, ORIGIN, proof_file(0, b"", checkpoint(1, merkle.mth(ENTRIES[:4])))], entry, NOT_THERE)
    # The longest path that a log can have, and one more hash.
    hashes = b"".join(hashlib.sha256(b"%d" % i).digest() for i in range(65))
    size = 2**64 - 1
    root = merkle.climb(0, size - 1, merkle.leaf(b"x"), hashes[:64 * 32])
    if root is None:
        raise SystemExit("This is not the longest path")
    note = checkpoint(size, root)
    check(program, "a path of 64 hashes", [KEY, ORIGIN, proof_file(0, hashes[:2048], note)], b"x", RIGHT)
    check(program, "a path of 63 hashes", [KEY, ORIGIN, proof_file(0, hashes[:2016], note)], b"x", NOT_THERE)
    check(program, "a path of 65 hashes", [KEY, ORIGIN, proof_file(0, hashes, note)], b"x", NO_PROOF)
    # Around the last block of the hash, which also covers a byte 0, and the program's buffer of 65536.
    for length in (0, 1, 54, 55, 56, 62, 63, 64, 65, 118, 119, 120, 127, 128, 65534, 65535, 65536, 65537, 131072, 300000):
        entry = bytes(i * 31 % 251 for i in range(length))
        arguments = [KEY, ORIGIN, proof_of([b"first", entry, b"last"], 1)]
        name = f"an entry of {length} bytes"
        check(program, name, arguments, entry, RIGHT)
        check(program, name + ", one more", arguments, entry + b"\0", NOT_THERE)
        for place in {0, length // 2, length - 1} if length else ():
            changed = entry[:place] + bytes([entry[place] ^ 1]) + entry[place + 1:]
            check(program, f"{name}, byte {place} changed", arguments, changed, NOT_THERE)


def input_cases(program, folder, skip_closed):
    # A pipe gives the input in uneven pieces.
    entry = bytes(i % 253 for i in range(200000))
    feeder = "import sys, time\nd = bytes(i % 253 for i in range(200000)); at = 0\n" \
             "for n in (1, 62, 2, 70000, 5, 129930):\n" \
             "    sys.stdout.buffer.write(d[at:at + n]); sys.stdout.buffer.flush(); at += n; time.sleep(0.02)\n"
    arguments = [KEY, ORIGIN, proof_of([entry, b"other"], 0)]
    with subprocess.Popen([sys.executable, "-c", feeder], stdout=subprocess.PIPE) as feed:
        done = subprocess.run([program, *arguments], stdin=feed.stdout, capture_output=True, timeout=120)
    expect("a slow pipe", done, RIGHT)
    # With these exit codes the program reads nothing.
    for what, given, code in (("no key", [b"", *arguments[1:]], NO_KEY), ("no proof", [*arguments[:2], b"x"], NO_PROOF),
                              ("another origin", [KEY, b"x", arguments[2]], NOT_SIGNED), ("no arguments", [], USAGE)):
        with tempfile.TemporaryFile() as file:
            file.write(entry)
            file.seek(0)
            done = subprocess.run([program, *given], stdin=file, capture_output=True, timeout=60)
            expect(f"{what}, the input", done, code)
            if os.lseek(file.fileno(), 0, os.SEEK_CUR) != 0:
                raise SystemExit(f"{what}: the program read from its input")
    arguments = [KEY, ORIGIN, proof_of([b""], 0)]
    # Linux fails every read of a folder, and every write to /dev/full.
    place = os.open(folder, os.O_RDONLY)
    expect("a folder", subprocess.run([program, *arguments], stdin=place, capture_output=True, timeout=60), NOT_READ)
    os.close(place)
    if os.path.exists("/dev/full"):
        global count
        count += 1
        with open("/dev/full", "wb") as full:
            done = subprocess.run([program, KEY, b"other", arguments[2]], stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=full, timeout=60)
        if (done.returncode, done.stdout) != (NOT_SIGNED, b""):
            raise SystemExit(f"a full device for the message: expected exit {NOT_SIGNED}, got exit {done.returncode}")
    if not skip_closed:
        done = subprocess.run(["sh", "-c", 'exec "$0" "$@" 0<&-', program, *arguments], capture_output=True, timeout=60)
        expect("no standard input", done, NOT_READ)


def large_case(program, folder):
    path, piece, pieces = folder / "large", bytes(range(256)) * 4096, 256
    leaf = hashlib.sha256(b"\0")
    with open(path, "wb") as file:
        for _ in range(pieces):
            file.write(piece)
            leaf.update(piece)
    text = proof_file(0, b"", checkpoint(1, leaf.digest()))
    with open(path, "rb") as file:
        start = time.perf_counter()
        done = subprocess.run([program, KEY, ORIGIN, text], stdin=file, capture_output=True, timeout=900)
        took = time.perf_counter() - start
    expect("256 MiB", done, RIGHT)
    print(f"256 MiB: {took:.2f} s, {path.stat().st_size / took / 1e6:.0f} MB/s")
    most = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    print(f"The most memory that any program took in all these runs: "
          f"{most / (1024 if sys.platform == 'linux' else 1048576):.0f} MiB")


def main():
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("program", type=Path)
    cli.add_argument("--large", action="store_true")
    cli.add_argument("--skip-closed-input", action="store_true")
    options = cli.parse_args()
    program = str(options.program.resolve())
    with tempfile.TemporaryDirectory() as folder:
        real_cases(program, Path(folder))
    library_cases(program)
    format_cases(program)
    log_cases(program)
    with tempfile.TemporaryDirectory() as folder:
        input_cases(program, Path(folder), options.skip_closed_input)
    if options.large:
        with tempfile.TemporaryDirectory() as folder:
            large_case(program, Path(folder))
    print(f"log_check gave the expected exit code and message in {count} runs.")


if __name__ == "__main__":
    main()
