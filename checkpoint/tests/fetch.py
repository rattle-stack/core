"""Fetch a real checkpoint of sum.golang.org and the inclusion proof of one record.

It only reads public data: the lookup endpoint for one module version, and the tiles of hashes from
which anyone can compute a proof (https://research.swtch.com/tlog and `golang.org/x/mod/sumdb/tlog`).
It writes vectors/gosumdb.json. reference.py checks that file and does not use the network.
"""

import base64
import datetime
import hashlib
import json
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVER = "https://sum.golang.org"
MODULE = "rsc.io/quote@v1.5.2"
TILES = {}


def get(path):
    request = urllib.request.Request(SERVER + path, headers={"User-Agent": "python-urllib"})
    with urllib.request.urlopen(request, timeout=60) as reply:
        return reply.read()


def tile(level, number, width):
    """The first `width` hashes of a tile. A server may have only the full tile."""
    if (level, number) not in TILES:
        name, rest = f"{number % 1000:03d}", number // 1000
        while rest:
            name, rest = f"x{rest % 1000:03d}/{name}", rest // 1000
        path = f"/tile/8/{level}/{name}"
        try:
            data = get(path if width == 256 else f"{path}.p/{width}")
        except urllib.error.HTTPError:
            if width == 256:
                raise
            data = get(path)
        TILES[level, number] = [data[i:i + 32] for i in range(0, len(data), 32)]
    found = TILES[level, number]
    if len(found) < width:
        raise ValueError("The tile is too short.")
    return found


def node(left, right):
    return hashlib.sha256(b"\1" + left + right).digest()


def whole(level, number, size):
    """The hash of the full subtree number `number` with 2^level entries."""
    if level % 8:
        return node(whole(level - 1, 2 * number, size), whole(level - 1, 2 * number + 1, size))
    at_level = size >> level
    return tile(level // 8, number // 256, min(256, at_level - number // 256 * 256))[number % 256]


def split(n):
    return 1 << (n - 1).bit_length() - 1


def root(start, end, size):
    n = end - start
    if n & (n - 1) == 0:
        level = n.bit_length() - 1
        return whole(level, start >> level, size)
    k = split(n)
    return node(root(start, start + k, size), root(start + k, end, size))


def path(index, start, end, size):
    if end - start == 1:
        return []
    k = start + split(end - start)
    if index < k:
        return path(index, start, k, size) + [root(k, end, size)]
    return path(index, k, end, size) + [root(start, k, size)]


def main():
    reply = get("/lookup/" + MODULE)
    number, rest = reply.split(b"\n", 1)
    record, note = rest.split(b"\n\n", 1)
    record += b"\n"
    index, size = int(number), int(note.split(b"\n")[1])
    proof = path(index, 0, size, size)
    if base64.b64encode(root(0, size, size)) != note.split(b"\n")[2]:
        raise ValueError("The tiles do not give the root of the checkpoint.")
    found = {
        "source": f"{SERVER}/lookup/{MODULE} and the tiles below {SERVER}/tile/8/",
        "fetched": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d"),
        "index": index,
        "record": record.decode(),
        "note": note.decode(),
        "path": [h.hex() for h in proof],
    }
    (HERE / "vectors").mkdir(exist_ok=True)
    (HERE / "vectors/gosumdb.json").write_text(json.dumps(found, indent=2, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
