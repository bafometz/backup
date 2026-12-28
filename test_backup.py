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
        self.script = self.root / "tools" / "backup.py"
        self.script.parent.mkdir()
        shutil.copyfile(backup.__file__, self.script)
        self.config = self.root / "example.toml"
        self.config.write_text('[backups.notes]\npaths = ["note.txt"]\n')
        (self.root / "note.txt").write_bytes(b"hello")
        self.output = self.root / "backups"
        self.identity = self.root / "identity.txt"

    def cli(self, *args, stdin="", ok=True):
        result = subprocess.run(
            [sys.executable, self.script, *args], cwd=self.root,
            input=stdin, text=True, capture_output=True,
        )
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        return result

    def test_config_next_to_script(self):
        config = self.script.with_name("config.toml")
        config.write_text('[backups.documents]\npaths = ["../note.txt"]\n')
        (self.root / "config.toml").write_text(self.config.read_text())
        self.cli("config", "validate")
        self.cli("config", "show", "documents")
        self.cli("--config", "./config.toml", "config", "show", "notes")
        self.cli("--config", "missing.toml", "config", "show", ok=False)
        if os.name == "posix":
            link = self.root / "alias.py"
            link.symlink_to(self.script)
            self.script = link
            self.cli("config", "show", "documents")
        config.unlink()
        self.cli("config", "show", ok=False)

    def roundtrip(self, key):
        self.cli("--config", self.config, "backup", stdin=key)
        archive, = self.output.glob("*.age")
        self.assertRegex(archive.name, r"^notes_\d{4}-\d\d-\d\d_\d\d-\d\d-\d\dZ\.tar\.gz\.age$")
        secret = next(line for line in self.identity.read_text().splitlines()
                      if line.startswith("AGE-SECRET-KEY-"))
        result = self.cli("decrypt", archive, stdin=secret)
        self.assertNotIn(secret, result.stdout + result.stderr)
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

    def install_stub(self):
        stub = self.root / "age"
        stub.write_text(f"""#!{sys.executable}
import sys
from pathlib import Path
args = sys.argv[1:]
if args[0] == '-d':
    assert args[1] == '-i' and len(args) == 4
    if args[2] == '-':
        assert sys.stdin.read() == 'AGE-SECRET-KEY-TEST\\n'
    else:
        assert Path(args[2]).is_file()
    data = Path(args[3]).read_bytes()
    sys.stdout.buffer.write(data[:-3])
    sys.exit(0 if data.endswith(b'END') else 1)
assert args[:2] == ['-r', 'age1test'] or (args[0] == '-R' and Path(args[1]).is_file())
assert args[2] == '-o'
Path(args[3]).write_bytes(sys.stdin.buffer.read() + b'END')
""")
        stub.chmod(0o700)
        self.identity.write_text("AGE-SECRET-KEY-TEST")

    @unittest.skipUnless(os.name == "posix", "uses executable script")
    def test_cli_paths(self):
        self.install_stub()
        home = self.root / "home"
        home.mkdir()
        (home / "public key.txt").touch()
        config_dir = home / "settings"
        config_dir.mkdir()
        (config_dir / "job.toml").write_text(
            '[backups.music]\npaths = ["../../note.txt"]\noutput_dir = "~/Мои копии"\n',
            encoding="utf-8",
        )
        with patch.dict(os.environ, HOME=str(home),
                        PATH=str(self.root) + os.pathsep + os.environ["PATH"]):
            self.cli("--config", "./home/settings/job.toml", "backup",
                     "--recipient-file", "./home/public key.txt")
            archive, = (home / "Мои копии").glob("*.age")
            self.cli("decrypt", f"~/Мои копии/{archive.name}", "-i", "home/../identity.txt",
                     "-o", "./result/new file.tar.gz")
            self.cli("decrypt", archive.relative_to(self.root), "-o", "~/second.tar.gz",
                     stdin="AGE-SECRET-KEY-TEST")
            for path in (self.root / "result/new file.tar.gz", home / "second.tar.gz"):
                with tarfile.open(path) as tar:
                    self.assertEqual(tar.extractfile("note.txt").read(), b"hello")

    @unittest.skipUnless(os.name == "posix", "uses executable script")
    def test_cli_with_stub(self):
        self.install_stub()
        with patch.dict(os.environ, PATH=str(self.root) + os.pathsep + os.environ["PATH"]):
            keys = self.root / "keys"
            keys.mkdir()
            (keys / "recipient.txt").touch()
            self.assertIn("Public age recipient", self.cli(
                "--config", self.config, "backup", ok=False
            ).stdout)
            self.cli("--config", self.config, "config", "validate")
            self.roundtrip("age1test")
            run = ("--config", self.config, "backup")
            self.cli(*run, "--recipient", "age1test")
            self.cli(*run, "--recipient-file", self.root / "age")
            self.cli(*run, "--ask-recipient", stdin="  \n", ok=False)
            self.cli(*run, "--recipient", "age1test", "--ask-recipient", ok=False)
            self.assertEqual(len(list(self.output.glob("*.age"))), 3)

            self.config.write_text(
                '[decrypt]\nidentity_file = "identity.txt"\n'
                '[backups.fixed]\npaths = ["note.txt"]\nrecipient_file = "keys/recipient.txt"\n'
                '[backups.one]\npaths = ["note.txt"]\n[backups.two]\npaths = ["note.txt"]\n'
            )
            self.cli(*run, "fixed")
            result = self.cli(*run, stdin="age1test")
            self.assertIn("recipient for one, two", result.stdout)
            self.assertEqual(result.stdout.count("Public age recipient"), 1)
            archive = next(self.output.glob("one_*.age"))
            self.cli("--config", self.config, "decrypt", archive)
            self.config.write_text('[defaults]\nrecipient_file = "keys/recipient.txt"\n'
                                   '[backups.notes]\npaths = ["note.txt"]\n')
            self.cli(*run)
            self.cli(*run, "--ask-recipient", stdin="age1test")
            (keys / "recipient.txt").unlink()
            self.assertNotIn("Public age recipient", self.cli(*run, ok=False).stdout)
            self.cli(*run, "--recipient", "age1test")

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

    def test_relative_recipient(self):
        folder = self.root / "settings"
        folder.mkdir()
        config = folder / "config.toml"
        (folder / "recipient.txt").touch()
        template = ('[defaults]\nformat = "tar.xz"\ndestinations = ["Dropbox:Backups"]\n'
                    '{}\n[backups.docs]\npaths = ["../note.txt"]\n')
        config.write_text(template.format('recipient_file = "./recipient.txt"'))
        self.cli("--config", "settings/config.toml", "config", "validate")
        self.assertEqual(backup.load_config(config)["docs"]["recipient_file"],
                         folder / "recipient.txt")
        config.write_text(template.format("# recipient_file=./recipient.txt"))
        self.assertIsNone(backup.load_config(config)["docs"]["recipient_file"])
        config.write_text(template.format("recipient_file=./recipient.txt"))
        error = self.cli("--config", config, "config", "validate", ok=False)
        self.assertIn('recipient_file = "./recipient.txt"', error.stderr)

    def test_hidden_input(self):
        with patch("sys.stdin.isatty", return_value=True), patch(
            "getpass.getpass", return_value="AGE-SECRET-KEY-TEST"
        ) as prompt:
            self.assertEqual(backup.read_private_key(), b"AGE-SECRET-KEY-TEST\n")
            prompt.assert_called_once()
            prompt.return_value = "./identity.txt"
            with self.assertRaises(ValueError):
                backup.read_private_key()

    def test_config_paths(self):
        home = self.root / "Мой профиль"
        home.mkdir()
        (home / "song.mp3").touch()
        config_dir = self.root / "Documents" / "config"
        config_dir.mkdir(parents=True)
        config = config_dir / "пример.toml"
        config.write_text(
            '[backups.docs]\npaths = ["..", "~/song.mp3"]\n'
            'output_dir = "../../Мои копии"\nrecipient_file = "~/public.txt"\n'
            '[decrypt]\nidentity_file = "../../identity.txt"\n', encoding="utf-8"
        )
        (home / "public.txt").touch()
        with patch.dict(os.environ, HOME=str(home), USERPROFILE=str(home)):
            self.cli("--config", "Documents/config/пример.toml", "config", "validate")
            job = backup.load_config(config)["docs"]
            self.assertEqual(job["paths"], [config_dir.parent.resolve(), home / "song.mp3"])
            self.assertEqual(job["output_dir"], self.root.resolve() / "Мои копии")
            self.assertEqual(job["recipient_file"], home / "public.txt")
            self.assertEqual(backup.read_config(config)["decrypt"]["identity_file"],
                             self.root.resolve() / "identity.txt")
            self.assertIn("Documents", [name for _, name in backup.all_entries(job)])
            config = home / "config.json"
            config.write_text('{"backups":{"home":{"paths":["~"],"output_dir":"../out"}}}')
            self.cli("--config", "~/config.json", "config", "validate")
            self.assertEqual(backup.load_config(config)["home"]["paths"], [home])

    @unittest.skipUnless(os.name == "posix", "uses symlinks")
    def test_parent_does_not_hide_source_link(self):
        (self.root / "dir").mkdir()
        (self.root / "link").symlink_to(self.root / "note.txt")
        self.config.write_text('[backups.notes]\npaths = ["dir/../link"]\n')
        result = self.cli("--config", self.config, "config", "validate", ok=False)
        self.assertIn("Links/reparse points", result.stderr)

    @unittest.skipUnless(os.name == "nt", "Windows native paths")
    def test_windows_paths(self):
        self.assertEqual(backup.expand_path(Path(r"~\Documents")), Path.home() / "Documents")
        for value in (r"D:\Documents", r"\\server\share\Documents"):
            self.assertEqual(backup.local_path(value, self.root, "paths"), Path(value))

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
