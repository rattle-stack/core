"""Every public constant of a library has its value in a contract.

Without that, a caller who reads only the contracts does not know the value, and every proof would also pass
with another one. docs/contract-attacks/ has the cases in which we found this.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parent.parent
CONSTANT = re.compile(r"^ *pub const (\w+):", re.MULTILINE)


def without_comments(text: str) -> str:
    """A `//` inside of a string also ends its line here. That can only hide a clause, not add one."""
    return "\n".join(line.split("//")[0] for line in text.splitlines())


def missing(text: str) -> list[str]:
    """The public constants in a library's source that no contract gives a value."""
    code = without_comments(text)
    return [name for name in CONSTANT.findall(code) if not re.search(rf"\btypes\.{name}\s*≡", code)]


class Constants(unittest.TestCase):
    def test_finds_a_constant_without_a_value(self) -> None:
        source = "pub const A: u8 = 1;\npub const B: u8 = 2;\n// types.B ≡ 2\nfn f() ensures { types.A ≡ 1 } {}\n"
        self.assertEqual(missing(source), ["B"])

    def test_libraries(self) -> None:
        places = sorted(path for path in ROOT.glob("*/src") if (path / "lib.rt").is_file())
        places = [path for path in places if path.parent.name != "scratch"]
        self.assertGreater(len(places), 60)
        for place in places:
            source = "\n".join(path.read_text(encoding="utf-8") for path in sorted(place.rglob("*.rt")))
            with self.subTest(library=place.parent.name):
                self.assertEqual(missing(source), [])


if __name__ == "__main__":
    unittest.main()
