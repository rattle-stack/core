"""Pack the small files of JSONTestSuite's test_parsing/ into vectors/jsontestsuite.json.

Give it the archive of one commit, from
https://github.com/nst/JSONTestSuite/archive/COMMIT.tar.gz. It reads the archive and runs nothing in it.
The two files above 10,000 bytes are left out: reference.py makes them again from their descriptions.
"""

import json
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main():
    files, licence = {}, None
    with tarfile.open(sys.argv[1]) as archive:
        for member in archive:
            if not member.isfile():
                continue
            name = member.name.split("/", 1)[1]
            if name == "LICENSE":
                licence = archive.extractfile(member).read().decode()
            if name.startswith("test_parsing/") and member.size <= 10000:
                files[name.removeprefix("test_parsing/")] = archive.extractfile(member).read().hex()
        commit = archive.pax_headers["comment"]
    packed = {
        "source": "https://github.com/nst/JSONTestSuite, folder test_parsing",
        "commit": commit,
        "licence": "MIT, in jsontestsuite-LICENSE",
        "files": dict(sorted(files.items())),
    }
    (HERE / "vectors/jsontestsuite.json").write_text(json.dumps(packed, indent=1) + "\n")
    (HERE / "vectors/jsontestsuite-LICENSE").write_text(licence)


if __name__ == "__main__":
    main()
