"""Ask the real ssh-keygen and git, and write vectors/openssh.json.

Needs ssh-keygen and git. It works in a fresh temporary folder that is also HOME, reads no configuration of
the user and no agent, and uses only the throwaway test keys of reference.py. reference.py compares the result
with its models and runs neither program.
"""

import base64
import json
import os
import subprocess
import tempfile
from pathlib import Path

import reference as model

HERE = Path(__file__).resolve().parent


def private_file(seed):
    """An OpenSSH private key file without a password, for ssh-keygen to read."""
    point, string = model.ed25519.public_key(seed), model.string
    inner = (bytes(8) + string(model.NAME) + string(point) + string(seed + point)
             + string(b"someone@example.com"))
    inner += bytes(range(1, 1 + -len(inner) % 8))
    data = (b"openssh-key-v1\0" + string(b"none") * 2 + string(b"") + (1).to_bytes(4, "big")
            + string(model.key_blob(point)) + string(inner))
    text = base64.b64encode(data)
    lines = b"".join(text[i:i + 70] + b"\n" for i in range(0, len(text), 70))
    return b"-----BEGIN OPENSSH PRIVATE KEY-----\n" + lines + b"-----END OPENSSH PRIVATE KEY-----\n"


def main():
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        environment = {
            "PATH": os.environ["PATH"], "HOME": str(folder), "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull, "GIT_AUTHOR_DATE": "1700000000 +0000",
            "GIT_COMMITTER_DATE": "1700000000 +0000", "LC_ALL": "C",
        }

        def run(*words, data=b"", check=False):
            return subprocess.run(words, input=data, env=environment, cwd=folder, check=check, capture_output=True)

        key = folder / "key"
        key.touch(mode=0o600)
        key.write_bytes(private_file(model.SEED))
        public = run("ssh-keygen", "-y", "-f", "key", check=True).stdout
        (folder / "signers").write_bytes(b"someone@example.com " + public)

        verified = {}
        for title, namespace, message, file in model.files():
            (folder / "file.sig").write_bytes(file)
            verified[title] = run("ssh-keygen", "-Y", "verify", "-f", "signers", "-I", "someone@example.com",
                                  "-n", namespace.decode(), "-s", "file.sig", data=message).returncode == 0
        keys = {}
        for title, line in model.key_lines():
            (folder / "line.pub").write_bytes(line)
            keys[title] = run("ssh-keygen", "-e", "-f", "line.pub").returncode == 0
        signed = [run("ssh-keygen", "-Y", "sign", "-f", "key", "-n", namespace.decode(), data=message,
                      check=True).stdout.decode() for namespace, message in model.SIGNED]

        git = ("git", "-c", "user.name=Some One", "-c", "user.email=someone@example.com", "-c", "gpg.format=ssh",
               "-c", "user.signingkey=" + str(key), "-c", "gpg.ssh.allowedSignersFile=" + str(folder / "signers"))
        run(*git, "init", "-q", "repository", check=True)
        run(*git, "-C", "repository", "commit", "-q", "-S", "--allow-empty", "-m", "A signed commit", check=True)
        run(*git, "-C", "repository", "verify-commit", "HEAD", check=True)
        commit = run(*git, "-C", "repository", "cat-file", "commit", "HEAD", check=True).stdout.decode()

        version = run("ssh", "-V").stderr.decode().strip()
    (HERE / "vectors/openssh.json").write_text(json.dumps({
        "programs": [version, run_version()], "public_key": public.decode(), "signed": signed, "commit": commit,
        "verified": verified, "keys": keys,
    }, indent=1) + "\n", encoding="utf-8")


def run_version():
    return subprocess.run(("git", "--version"), check=True, capture_output=True, text=True).stdout.strip()


if __name__ == "__main__":
    main()
