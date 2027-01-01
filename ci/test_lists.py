"""A library that is missing from one list would ship without its proofs being checked, or not ship at all."""
from pathlib import Path
import re
import subprocess
import unittest

import crates_consumer
import crates_package
import package


class ListTests(unittest.TestCase):
    def test_every_library_is_proved_packed_and_described(self):
        root = package.ROOT
        folders = {p.parent.name for p in Path(root).glob("*/BUILD.bazel") if (p.parent / "src/lib.rt").exists()}
        labels = subprocess.check_output(["bash", "verify.sh", "--labels"], cwd=root, text=True).split()
        proved = {m[1] for m in (re.fullmatch(r"//\w+:stack_(\w+)", label) for label in labels) if m}
        self.assertEqual(proved, folders)
        self.assertEqual(set(package.TARGETS), folders)
        self.assertEqual(set(crates_package.ABOUT), folders)
        for folder, uses in package.TARGETS.items():
            build = (Path(root) / folder / "BUILD.bazel").read_text(encoding="utf-8")
            self.assertEqual(sorted(uses), sorted(set(re.findall(r'"//(\w+):stack_\w+"', build))), folder)
        tests = {f"//{folder}:{target}" for folder, target, _ in crates_consumer.TESTS}
        self.assertLessEqual(tests, set(labels))
        for folder, target, library in crates_consumer.TESTS:
            # A test's program may import only what its BUILD.bazel names, and the library it checks is there.
            text = "".join(p.read_text(encoding="utf-8") for p in (Path(root) / folder).rglob("src/*.rt")
                           if not p.relative_to(Path(root) / folder).parts[0].startswith("wrong"))
            self.assertIn(library, crates_consumer.uses(folder), target)
            self.assertLessEqual(set(re.findall(r"^use stack_(\w+)", text, re.M)), set(crates_consumer.uses(folder)), target)
        for folder in folders:
            self.assertIn(f"]({folder}/", (Path(root) / "README.md").read_text(encoding="utf-8"), folder)


if __name__ == "__main__":
    unittest.main()
