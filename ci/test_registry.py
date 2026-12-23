"""Offline release checks for ZIP pins, registry metadata and a valid consumer."""
from hashlib import sha256
import io
import json
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
import unittest

from package import files, package
from registry import stage, validate
from check_archive import dependency_closure


class RegistryTest(unittest.TestCase):
    def test_independent_transitive_closures(self):
        libraries = self.info["libraries"]
        self.assertEqual(libraries["matrix"]["uses"], ["linear"])
        self.assertEqual(dependency_closure(libraries, "matrix"), {"matrix", "linear", "math"})
        self.assertEqual(dependency_closure(libraries, "frames"), {"frames", "binary", "bytes"})
        self.assertEqual(dependency_closure(libraries, "queue"), {"queue"})
        self.assertEqual(dependency_closure(libraries, "rle"), {"rle"})
        self.assertEqual(dependency_closure(libraries, "text"), {"text"})
        self.assertEqual(dependency_closure(libraries, "binary"), {"binary", "bytes"})

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.dist = self.root / "one"
        self.info = package(self.dist)
        self.tar = self.dist / (self.info["strip_prefix"] + ".tar.gz")
        self.checksum = self.dist / (self.tar.name + ".sha256")

    def test_reproducible_source_archives(self):
        other = self.root / "two"
        package(other)
        read = lambda folder: {x.name: x.read_bytes() for x in folder.iterdir()}
        self.assertEqual(read(self.dist), read(other))
        self.assertEqual(self.info, validate(self.dist)[0])
        self.assertTrue(self.info["url"].endswith(".zip"))
        self.assertEqual(self.info["files"], {k: sha256(v).hexdigest() for k, v in files().items()})
        for required in ("MODULE.bazel", "LICENSE", "NOTICE"):
            self.assertIn(required, self.info["files"])

    def test_registry_redirects_to_release_and_preserves_module(self):
        dst = self.root / "registry"
        info = stage(self.dist, dst)
        record = dst / "modules" / info["module"] / info["version"]
        source = json.loads((record / "source.json").read_bytes())
        self.assertEqual(source["url"], self.tar.resolve().as_uri())
        self.assertEqual(source["strip_prefix"], info["strip_prefix"])
        self.assertEqual(source["integrity"], validate(self.dist)[2])
        self.assertEqual((record / "MODULE.bazel").read_bytes(), files()["MODULE.bazel"])
        with self.assertRaises(FileExistsError):
            stage(self.dist, dst)

    def test_changed_archive_fails_before_staging(self):
        with self.tar.open("ab") as stream:
            stream.write(b"!")  # gzip readers may otherwise ignore trailing bytes
        with self.assertRaisesRegex(ValueError, "Registry checksum"):
            stage(self.dist, self.root / "registry")
        self.assertFalse((self.root / "registry").exists())

    def test_resealed_changed_license_does_not_match_zip(self):
        # Construct a broken package inside the isolated test directory.
        with tarfile.open(self.tar, "w:gz") as stream:
            for name, data in files().items():
                if name == "LICENSE":
                    data = b"changed"
                entry = tarfile.TarInfo(self.info["strip_prefix"] + "/" + name)
                entry.size = len(data)
                stream.addfile(entry, io.BytesIO(data))
        self.checksum.write_text(f"{sha256(self.tar.read_bytes()).hexdigest()}  {self.tar.name}\n")
        with self.assertRaisesRegex(ValueError, "Registry content mismatch"):
            validate(self.dist)
