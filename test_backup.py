import errno
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import backup


class BackupTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.config = self.root / "example.toml"
        self.config.write_text('[backups.notes]\npaths = ["note.txt"]\n')
        (self.root / "note.txt").write_bytes(b"hello")
        self.output = self.root / "backups"
        self.identity = self.root / "identity.txt"

    def cli(self, *args, stdin="", ok=True):
        result = subprocess.run(
            [sys.executable, backup.__file__, *args], cwd=self.root,
            input=stdin, text=True, capture_output=True,
        )
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        return result

    def roundtrip(self, key):
        self.cli("--config", self.config, "backup", "--ask-recipient", stdin=key)
        archive, = self.output.glob("*.age")
        self.assertRegex(archive.name, r"^notes_\d{4}-\d\d-\d\d_\d\d-\d\d-\d\dZ\.tar\.gz\.age$")
        self.cli("decrypt", archive, "-i", self.identity)
        with tarfile.open(archive.with_suffix("")) as tar:
            self.assertEqual(tar.extractfile("note.txt").read(), b"hello")
        self.cli("decrypt", archive, "-i", self.identity, ok=False)
        archive.write_bytes(archive.read_bytes()[:-3])
        target = self.root / "new" / "test.tar.gz"
        self.cli("decrypt", archive, "-i", self.identity, "-o", target, ok=False)
        self.assertFalse(target.exists())
        self.assertFalse(list(target.parent.glob(".decrypt-*")))

    @unittest.skipUnless(shutil.which("age") and shutil.which("age-keygen"), "requires age")
    def test_age(self):
        subprocess.run(["age-keygen", "-o", self.identity], check=True)
        key = subprocess.check_output(["age-keygen", "-y", self.identity], text=True)
        self.roundtrip(key)

    @unittest.skipUnless(os.name == "posix", "uses executable script")
    def test_cli_with_stub(self):
        stub = self.root / "age"
        stub.write_text(f"""#!{sys.executable}
import sys
from pathlib import Path
args = sys.argv[1:]
if args[0] == '-d':
    assert args[1] == '-i' and Path(args[2]).is_file()
    data = Path(args[3]).read_bytes()
    sys.stdout.buffer.write(data[:-3])
    sys.exit(0 if data.endswith(b'END') else 1)
assert args[:2] == ['-r', 'age1test'] or (args[0] == '-R' and Path(args[1]).is_file())
assert args[2] == '-o'
Path(args[3]).write_bytes(sys.stdin.buffer.read() + b'END')
""")
        stub.chmod(0o700)
        self.identity.touch()
        with patch.dict(os.environ, PATH=str(self.root) + os.pathsep + os.environ["PATH"]):
            self.roundtrip("age1test")
            run = ("--config", self.config, "backup")
            self.cli(*run, "--recipient", "age1test")
            self.cli(*run, "--recipient-file", stub)
            self.cli(*run, "--ask-recipient", stdin="  \n", ok=False)
            self.cli(*run, "--recipient", "age1test", "--ask-recipient", ok=False)
            self.assertEqual(len(list(self.output.glob("*.age"))), 3)

    @unittest.skipUnless(os.name == "posix", "POSIX fallback")
    def test_no_hardlinks(self):
        partial = self.root / "partial"
        target = self.root / "target"
        partial.write_bytes(b"complete")
        with patch.object(Path, "hardlink_to", side_effect=OSError(errno.ENOTSUP, "unsupported")):
            backup.publish(partial, target)
            partial.write_bytes(b"other")
            with self.assertRaises(FileExistsError):
                backup.publish(partial, target)
            self.assertEqual(target.read_bytes(), b"complete")

    def test_collision(self):
        job = backup.load_config(self.config)["notes"]
        def write_stub(job, path):
            path.write_bytes(b"new")
        with patch.object(backup, "datetime") as clock, patch.object(backup, "encrypt_archive", write_stub):
            clock.now.return_value.strftime.return_value = "fixed"
            self.output.mkdir()
            first = self.output / "notes_fixed.tar.gz.age"
            first.write_bytes(b"old")
            backup.backup("notes", job)
            self.assertEqual(first.read_bytes(), b"old")
            self.assertEqual((self.output / "notes_fixed_2.tar.gz.age").read_bytes(), b"new")
