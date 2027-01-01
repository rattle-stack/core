"""Run the built ssh_verify and compare its exit code and message with what is expected.

check.py PROGRAM                   the recorded cases of sshsig/tests, files signed here, and git if it is there
check.py PROGRAM --ssh-keygen SSH_KEYGEN  also files signed by that program with fresh keys, and both must agree
check.py PROGRAM --large           also a file of 256 MiB
check.py PROGRAM --skip-closed-input      without the run that has no standard input, for emulators

The proof covers every input. This covers what the proof takes as given: the compiler's output on a real
Linux, and that the definition is the format that people use. The model is sshsig/tests/reference.py.
"""
import argparse
import importlib.util
import os
import re
import resource
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORE = HERE.parents[2]
spec = importlib.util.spec_from_file_location("sshsig_reference", CORE / "sshsig/tests/reference.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)

RIGHT, WRONG, USAGE, NOT_READ, NO_KEY, NO_NAMESPACE = range(6)
MESSAGES = {
    RIGHT: b"",
    WRONG: b"The signature is not right for this input, key and namespace.\n",
    USAGE: b"Usage: ssh_verify PUBLIC_KEY_LINE NAMESPACE SIGNATURE_TEXT < file\n",
    NOT_READ: b"The input could not be read.\n",
    NO_KEY: b"The first argument is not the line of an ssh-ed25519 public key.\n",
    NO_NAMESPACE: b"The namespace has to have 1 to 256 bytes.\n",
}
POINT = model.ed25519.public_key(model.SEED)
LINE = model.record()["public_key"].encode()

count = 0


def expect(what, done, code):
    global count
    count += 1
    got = (done.returncode, done.stdout, done.stderr)
    if got != (code, b"", MESSAGES[code]):
        raise SystemExit(f"{what}: expected exit {code}, got exit {got[0]} with the output {got[1]!r} and the "
                         f"message {got[2]!r}")


def run(program, arguments, data):
    """Give the program a file with this data as its standard input."""
    with tempfile.TemporaryFile() as file:
        file.write(data)
        file.seek(0)
        return subprocess.run([program, *arguments], stdin=file, capture_output=True, timeout=120)


def verdict(line, namespace, message, file):
    """The exit code that the program should give."""
    point = model.parse_key(line)
    if point is None:
        return NO_KEY
    if not 1 <= len(namespace) <= 256:
        return NO_NAMESPACE
    return RIGHT if model.verify(point, namespace, message, file) else WRONG


def flipped(data, place):
    return data[:place] + bytes([data[place] ^ 1]) + data[place + 1:]


def recorded_cases(program):
    """All of sshsig/tests, but for the files with a NUL, which no argument can hold."""
    left_out = 0
    for title, namespace, message, file in model.files():
        if b"\0" in file:
            left_out += 1
            continue
        expect(title, run(program, [LINE, namespace, file], message), verdict(LINE, namespace, message, file))
    if left_out != 1:
        raise SystemExit(f"{left_out} files have a NUL")
    good = model.sign(model.SEED, b"file", model.MESSAGE)
    for title, line in model.key_lines():
        expect(f"a key line: {title}", run(program, [line, b"file", good], model.MESSAGE),
               verdict(line, b"file", model.MESSAGE, good))
    for (namespace, message), file in zip(model.SIGNED, model.record()["signed"], strict=True):
        expect(f"written by ssh-keygen, {len(message)} bytes", run(program, [LINE, namespace, file], message), RIGHT)
    payload, signature = model.commit()
    expect("a commit that git signed", run(program, [LINE, b"git", signature], payload), RIGHT)
    expect("a commit, for files", run(program, [LINE, b"file", signature], payload), WRONG)
    # What $(cat FILE) leaves of a file with CRLF, and what the README's line leaves.
    windows = good.replace(b"\n", b"\r\n")
    expect("CRLF, through the shell", run(program, [LINE, b"file", windows.rstrip(b"\n")], model.MESSAGE), WRONG)
    expect("CRLF, without the CR", run(program, [LINE, b"file", windows.replace(b"\r", b"").rstrip(b"\n")],
                                       model.MESSAGE), RIGHT)


def own_cases(program):
    other = b"ssh-ed25519 " + model.base64.b64encode(model.key_blob(model.ed25519.public_key(model.OTHER_SEED)))
    for algorithm in (b"sha512", b"sha256"):
        # Around the last block of each hash, and the program's buffer of 65536.
        for size in (0, 1, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, 65535, 65536, 65537, 300000):
            data = bytes(i * 31 % 251 for i in range(size))
            file = model.armor(model.make(model.SEED, b"file", data, algorithm))
            name = f"{algorithm.decode()}, {size} bytes"
            expect(name, run(program, [LINE, b"file", file], data), RIGHT)
            expect(name + ", other key", run(program, [other, b"file", file], data), WRONG)
            expect(name + ", other namespace", run(program, [LINE, b"git", file], data), WRONG)
            expect(name + ", one more", run(program, [LINE, b"file", file], data + b"\0"), WRONG)
            for place in {0, size // 2, size - 1} if size else ():
                expect(f"{name}, bit changed at {place}", run(program, [LINE, b"file", file], flipped(data, place)),
                       WRONG)
        # The program finds the name of the algorithm behind a namespace of any length.
        for length in (*range(1, 9), 127, 255, 256):
            namespace = b"n" * length
            file = model.armor(model.make(model.SEED, namespace, b"x", algorithm))
            expect(f"{algorithm.decode()}, a namespace of {length}", run(program, [LINE, namespace, file], b"x"), RIGHT)
        file = model.armor(model.make(model.SEED, b"file", b"x", algorithm))
        for place in range(len(file)):
            changed = flipped(file, place)
            if b"\0" not in changed:
                expect(f"{algorithm.decode()}, byte {place} of the file changed",
                       run(program, [LINE, b"file", changed], b"x"), verdict(LINE, b"file", b"x", changed))
    file = model.sign(model.SEED, b"file", b"x")
    for arguments in ([], [LINE], [LINE, b"file"], [LINE, b"file", file, b"more"]):
        expect(f"{len(arguments)} arguments", run(program, arguments, b"x"), USAGE)
    expect("a long text that is no signature", run(program, [LINE, b"file", b"A" * 100000], b"x"), WRONG)


def input_cases(program, folder, skip_closed):
    # A pipe gives the input in uneven pieces.
    data = bytes(i % 253 for i in range(200000))
    feeder = "import sys, time\nd = bytes(i % 253 for i in range(200000)); at = 0\n" \
             "for n in (1, 126, 2, 70000, 5, 129866):\n" \
             "    sys.stdout.buffer.write(d[at:at + n]); sys.stdout.buffer.flush(); at += n; time.sleep(0.02)\n"
    for algorithm in (b"sha512", b"sha256"):
        file = model.armor(model.make(model.SEED, b"file", data, algorithm))
        with subprocess.Popen([sys.executable, "-c", feeder], stdout=subprocess.PIPE) as feed:
            done = subprocess.run([program, LINE, b"file", file], stdin=feed.stdout, capture_output=True, timeout=120)
        expect(f"{algorithm.decode()}, a slow pipe", done, RIGHT)
    file = model.sign(model.SEED, b"file", b"")
    # Linux fails every read of a folder, and every write to /dev/full.
    place = os.open(folder, os.O_RDONLY)
    expect("a folder", subprocess.run([program, LINE, b"file", file], stdin=place, capture_output=True, timeout=60),
           NOT_READ)
    os.close(place)
    if os.path.exists("/dev/full"):
        global count
        count += 1
        with open("/dev/full", "wb") as full:
            done = subprocess.run([program, LINE, b"git", file], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=full, timeout=60)
        if (done.returncode, done.stdout) != (WRONG, b""):
            raise SystemExit(f"a full device for the message: expected exit {WRONG}, got exit {done.returncode}")
    if not skip_closed:
        done = subprocess.run(["sh", "-c", 'exec "$0" "$@" 0<&-', program, LINE, b"file", file], capture_output=True,
                              timeout=60)
        expect("no standard input", done, NOT_READ)


def tools(folder):
    """Run other programs without the user's settings, keys or agent."""
    environment = {"PATH": os.environ["PATH"], "HOME": str(folder), "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
                   "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0"}

    def tool(*words, data=b"", check=True, **more):
        done = subprocess.run(words, input=data, env=environment, cwd=folder, capture_output=True, timeout=120, **more)
        if check and done.returncode:
            raise SystemExit(f"{words[0]} failed: {done.stderr.decode(errors='replace')}")
        return done

    return tool


def fresh_key(tool, keygen, folder, name):
    """Make a key for this run. Its .pub line, and the signers file that ssh-keygen and git want."""
    tool(keygen, "-q", "-t", "ed25519", "-N", "", "-C", "someone@example.com", "-f", name)
    line = (folder / f"{name}.pub").read_bytes()
    (folder / f"{name}.signers").write_bytes(b"someone@example.com " + line)
    return line


def keygen_cases(program, folder, keygen):
    tool = tools(folder)
    lines = [fresh_key(tool, keygen, folder, name) for name in ("one", "two")]
    for size in (0, 1000, 200001):
        data = os.urandom(size)
        for algorithm in ("sha512", "sha256"):
            for namespace in ("file", "git", "a@example.com"):
                file = tool(keygen, "-Y", "sign", "-f", "one", "-n", namespace, "-O", f"hashalg={algorithm}",
                            data=data).stdout
                at = len(file) // 2
                while not chr(file[at]).isalpha():
                    at += 1
                damaged = file[:at] + bytes([file[at] ^ 32]) + file[at + 1:]
                for what, signer, asked, text, message, code in (
                    ("genuine", 0, namespace, file, data, RIGHT),
                    ("another key", 1, namespace, file, data, WRONG),
                    ("another namespace", 0, "other", file, data, WRONG),
                    ("a changed signature file", 0, namespace, damaged, data, WRONG),
                    ("one more byte", 0, namespace, file, data + b"x", WRONG),
                ):
                    (folder / "sig").write_bytes(text)
                    theirs = tool(keygen, "-Y", "verify", "-f", ("one", "two")[signer] + ".signers", "-I",
                                  "someone@example.com", "-n", asked, "-s", "sig", data=message, check=False).returncode
                    name = f"ssh-keygen, {size} bytes, {algorithm}, {namespace}, {what}"
                    if (theirs == 0) != (code == RIGHT):
                        raise SystemExit(f"{name}: ssh-keygen itself answers {theirs}")
                    expect(name, run(program, [lines[signer], asked, text], message), code)


def recipe():
    """The lines of shell in the README."""
    found = re.search(r"```sh\n(commit=.*?)```", (HERE.parent / "README.md").read_text(encoding="utf-8"), re.DOTALL)
    return found[1]


def git_cases(program, folder, keygen):
    tool, place = tools(folder), folder / "repository"
    fresh_key(tool, keygen, folder, "one")
    fresh_key(tool, keygen, folder, "two")
    (folder / "bin").mkdir()
    (folder / "bin/ssh_verify").symlink_to(program)
    git = ("git", "-C", str(place), "-c", "user.name=Some One", "-c", "user.email=someone@example.com", "-c",
           "gpg.format=ssh", "-c", f"gpg.ssh.program={shutil.which(keygen)}", "-c", f"user.signingkey={folder / 'one'}",
           "-c", f"gpg.ssh.allowedSignersFile={folder / 'one.signers'}", "-c", "commit.gpgsign=false")
    tool("git", "init", "-q", str(place))

    def check(what, code, key="one"):
        theirs = tool(*git, "verify-commit", "HEAD", check=False).returncode
        if key == "one" and (theirs == 0) != (code == RIGHT):
            raise SystemExit(f"{what}: git itself answers {theirs}")
        shutil.copy(folder / f"{key}.pub", place / "id_ed25519.pub")
        script = f'PATH="{folder / "bin"}:$PATH"\ncd "{place}"\n' + recipe()
        expect(what, tool("sh", "-c", script, check=False), code)

    def put(data):
        """Make this text the commit HEAD."""
        name = tool(*git, "hash-object", "-t", "commit", "-w", "--stdin", data=data).stdout.decode().strip()
        tool(*git, "update-ref", "HEAD", name)

    tool(*git, "commit", "-q", "--allow-empty", "-m", "Not signed")
    check("a commit without a signature", WRONG)
    tool(*git, "commit", "-q", "-S", "--allow-empty", "-m", "Signed", "-m", "With a second paragraph: päper, $HOME")
    check("a signed commit", RIGHT)
    check("a signed commit, another key", WRONG, "two")
    signed = tool(*git, "cat-file", "commit", "HEAD").stdout
    put(signed.replace(b"second", b"third"))
    check("a signed commit, changed", WRONG)
    put(signed.replace(b"author Some", b"author Same"))
    check("a signed commit, another author", WRONG)
    # The signature of another commit in the message is no signature of this one.
    front, text = signed.split(b"\n\n", 1)
    at = front.index(b"gpgsig ")
    end = front.index(b"END SSH SIGNATURE-----\n", at) + 23 if b"END SSH SIGNATURE-----\n" in front[at:] else len(front)
    put((front[:at] + front[end:]).rstrip(b"\n") + b"\n\n" + front[at:end].rstrip(b"\n") + b"\n" + text)
    check("a signature in the message", WRONG)
    tree = tool(*git, "rev-parse", "HEAD^{tree}").stdout.decode().strip()
    parents = [tool(*git, "commit-tree", tree, "-m", word).stdout.decode().strip() for word in ("a", "b")]
    for what, message in (("no newline at the end", b"Merged"), ("an empty message", b""),
                          ("empty lines at the end", b"Merged\n\n\n"), ("gpgsig in the message", b"x\n\ngpgsig y\n z\n")):
        name = tool(*git, "commit-tree", tree, "-S", "-p", parents[0], "-p", parents[1], data=message).stdout
        tool(*git, "update-ref", "HEAD", name.decode().strip())
        check(f"a signed merge, {what}", RIGHT)


def large_cases(program, folder):
    path, piece, pieces = folder / "large", bytes(range(256)) * 4096, 256
    hashes = {name: model.hashlib.new(name) for name in ("sha512", "sha256")}
    with open(path, "wb") as file:
        for _ in range(pieces):
            file.write(piece)
            for one in hashes.values():
                one.update(piece)
    for name, one in hashes.items():
        data = model.signed_data(b"file", name.encode(), one.digest())
        text = model.armor(model.make_blob(POINT, b"file", name.encode(), model.ed25519.sign(model.SEED, data)))
        with open(path, "rb") as file:
            start = time.perf_counter()
            done = subprocess.run([program, LINE, b"file", text], stdin=file, capture_output=True, timeout=900)
            took = time.perf_counter() - start
        expect(f"256 MiB with {name}", done, RIGHT)
        print(f"256 MiB with {name}: {took:.2f} s, {path.stat().st_size / took / 1e6:.0f} MB/s")
    most = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    print(f"The most memory that any program took in all these runs: {most / (1024 if sys.platform == 'linux' else 1048576):.0f} MiB")


def main():
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("program", type=Path)
    cli.add_argument("--ssh-keygen", metavar="SSH_KEYGEN")
    cli.add_argument("--large", action="store_true")
    cli.add_argument("--skip-closed-input", action="store_true")
    options = cli.parse_args()
    program = str(options.program.resolve())
    recorded_cases(program)
    own_cases(program)
    with tempfile.TemporaryDirectory() as folder:
        input_cases(program, Path(folder), options.skip_closed_input)
    if options.large:
        with tempfile.TemporaryDirectory() as folder:
            large_cases(program, Path(folder))
    keygen = options.ssh_keygen and shutil.which(options.ssh_keygen)
    if options.ssh_keygen:
        if keygen is None:
            raise SystemExit(f"There is no {options.ssh_keygen}")
        with tempfile.TemporaryDirectory() as folder:
            keygen_cases(program, Path(folder), str(Path(keygen).absolute()))
    missing = [name for name in ("git", "perl", "ssh-keygen") if shutil.which(name) is None]
    if missing:
        print(f"Left out the commits: there is no {' or '.join(missing)}.")
    else:
        with tempfile.TemporaryDirectory() as folder:
            git_cases(program, Path(folder), keygen or shutil.which("ssh-keygen"))
    print(f"ssh_verify gave the expected exit code and message in {count} runs.")


if __name__ == "__main__":
    main()
