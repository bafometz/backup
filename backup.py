#!/usr/bin/env python3
"""Cross-platform, fail-fast encrypted backups. Python 3.11+, age, rclone."""
from __future__ import annotations

import argparse
import bz2
import errno
import fnmatch
import getpass
import gzip
import hashlib
import json
import lzma
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import warnings
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO, Iterator

FORMATS = {"tar", "tar.gz", "tar.bz2", "tar.xz", "zip"}
DEFAULTS = {
    "format": "tar.gz",
    "compression_level": 6,
    "output_dir": "./backups",
    "recipient_file": None,
    "destinations": [],
    "retries": 3,
    "verify": True,
    "exclude": [],
    "keep_local": True,
    "enabled": True,
}
JOB_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]*\Z")


def fail(message: str) -> None:
    raise ValueError(message)


def table(value: Any, label: str) -> dict:
    if not isinstance(value, dict):
        fail(f"{label}: expected a table/object")
    return value


def check_keys(value: dict, allowed: set[str], label: str) -> None:
    unknown = value.keys() - allowed
    if unknown:
        fail(f"{label}: unknown settings: {', '.join(sorted(unknown))}")


def string_list(value: Any, label: str) -> list[str]:
    if not isinstance(value, list) or any(
        not isinstance(item, str) or not item.strip() for item in value
    ):
        fail(f"{label}: expected a list of non-empty strings")
    return value


def expand_path(path: Path, base: Path | None = None) -> Path:
    path = path.expanduser()
    if not path.is_absolute():
        path = (base if base is not None else Path.cwd()) / path
    # Resolve through the last ".." only. Keep the final source link visible to lstat.
    if ".." in path.parts:
        parts = path.parts
        end = len(parts) - parts[::-1].index("..")
        path = Path(*parts[:end]).resolve().joinpath(*parts[end:])
    return path


def local_path(value: Any, base: Path, label: str) -> Path:
    if not isinstance(value, str) or not value.strip():
        fail(f"{label}: expected a non-empty path")
    return expand_path(Path(value), base)


def json_object(pairs: list[tuple[str, Any]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            fail(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def read_config(path: Path) -> dict:
    path = expand_path(path)
    if path.suffix.lower() == ".toml":
        with path.open("rb") as stream:
            try:
                config = tomllib.load(stream)
            except tomllib.TOMLDecodeError as error:
                raise ValueError(
                    f'{path}: {error}. Quote TOML paths, e.g. recipient_file = "./recipient.txt"'
                ) from error
    elif path.suffix.lower() == ".json":
        with path.open(encoding="utf-8-sig") as stream:
            config = json.load(stream, object_pairs_hook=json_object)
    else:
        fail(f"Unsupported config file extension: {path.suffix}")

    config = table(config, "config")
    check_keys(config, {"version", "defaults", "backups", "decrypt"}, "config")
    if type(config.get("version", 1)) is not int or config.get("version", 1) != 1:
        fail("Unsupported configuration version; expected 1")

    settings = table(config.get("decrypt", {}), "decrypt")
    check_keys(settings, {"identity_file"}, "decrypt")
    if "identity_file" in settings:
        settings["identity_file"] = local_path(
            settings["identity_file"], path.parent, "decrypt.identity_file"
        )
    return config


def load_config(path: Path) -> dict[str, dict]:
    path = expand_path(path)
    config = read_config(path)
    defaults = table(config.get("defaults", {}), "defaults")
    check_keys(defaults, set(DEFAULTS), "defaults")
    jobs = table(config.get("backups"), "backups")
    if not jobs:
        fail("Define at least one backup in [backups]")

    resolved = {}
    names: set[str] = set()
    for name, settings in jobs.items():
        if not JOB_NAME.fullmatch(name) or name.casefold() in names:
            fail(f"Invalid or duplicate backup name: {name!r}")
        names.add(name.casefold())
        settings = table(settings, f"backups.{name}")
        check_keys(settings, {*DEFAULTS, "paths"}, f"backups.{name}")
        # A specified list replaces the inherited list; omission inherits.
        job = DEFAULTS | defaults | settings
        validate_settings(job, name, path.parent)
        resolved[name] = job
    return resolved


def validate_settings(job: dict, name: str, base: Path) -> None:
    label = f"backups.{name}"
    fmt = job["format"]
    if not isinstance(fmt, str) or fmt not in FORMATS:
        fail(f"{label}.format: choose from {', '.join(sorted(FORMATS))}")

    level = job["compression_level"]
    if type(level) is not int or not 1 <= level <= 9:
        fail(f"{label}.compression_level: expected an integer from 1 to 9")

    if type(job["retries"]) is not int or job["retries"] < 1:
        fail(f"{label}.retries: expected an integer >= 1")

    for key in ("verify", "keep_local", "enabled"):
        if type(job[key]) is not bool:
            fail(f"{label}.{key}: expected a boolean")

    for key in ("destinations", "exclude"):
        string_list(job[key], f"{label}.{key}")

    for destination in job["destinations"]:
        # Normal configured rclone remote syntax: name:path (bucket for S3).
        if ":" not in destination or not destination.split(":", 1)[0].strip():
            fail(f"{label}.destinations: expected remote:path, got {destination!r}")
        if destination.startswith("-"):
            fail(f"{label}.destinations: invalid remote: {destination!r}")

    if len(set(job["destinations"])) != len(job["destinations"]):
        fail(f"{label}.destinations: duplicate targets")
    if not job["destinations"] and not job["keep_local"]:
        fail(f"{label}: keep_local=false requires at least one destination")

    paths = string_list(job.get("paths"), f"{label}.paths")
    if not paths:
        fail(f"{label}.paths: at least one source is required")
    job["paths"] = [local_path(p, base, f"{label}.paths") for p in paths]
    job["output_dir"] = local_path(job["output_dir"], base, f"{label}.output_dir")
    if job["recipient_file"] is not None:
        job["recipient_file"] = local_path(
            job["recipient_file"], base, f"{label}.recipient_file"
        )


def source_kind(path: Path) -> str:
    """Never follow symlinks, Windows reparse points, or special files."""
    info = path.lstat()  # Missing/inaccessible files raise naturally.
    if stat.S_ISLNK(info.st_mode) or (
        getattr(info, "st_file_attributes", 0)
        & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    ):
        fail(f"Links/reparse points are not supported: {path}")
    if stat.S_ISDIR(info.st_mode):
        return "dir"
    if stat.S_ISREG(info.st_mode):
        return "file"
    fail(f"Unsupported special file: {path}")


def preflight(name: str, job: dict) -> None:
    recipient = job["recipient_file"]
    if recipient is not None and not recipient.is_file():
        raise FileNotFoundError(f"{name}: recipient file not found: {recipient}")
    output = job["output_dir"].resolve()
    seen: set[str] = set()
    for path in job["paths"]:
        kind = source_kind(path)
        root = path.name
        # A filesystem root or duplicate basename would produce ambiguous entries.
        if not root or root in (".", "..") or root.casefold() in seen:
            fail(f"{name}: invalid or colliding source basename: {path}")
        seen.add(root.casefold())
        if kind == "dir" and output.is_relative_to(path.resolve()):
            fail(f"{name}: output directory is inside source: {path}")
        if recipient is None:
            continue
        if kind == "dir" and recipient.resolve().is_relative_to(path.resolve()):
            # Public key is not secret, but the adjacent identity may be.
            fail(f"{name}: move the recipient/key directory outside the source: {path}")
        if path.resolve() == recipient.resolve():
            fail(f"{name}: recipient file is not a backup source: {path}")


def excluded(arcname: str, patterns: list[str]) -> bool:
    basename = arcname.rsplit("/", 1)[-1]
    return any(
        fnmatch.fnmatchcase(arcname if "/" in pattern else basename, pattern)
        for pattern in patterns
    )


def entries(path: Path, arcname: str, patterns: list[str]) -> Iterator[tuple[Path, str]]:
    if excluded(arcname, patterns):
        return
    kind = source_kind(path)
    yield path, arcname
    if kind == "dir":
        for child in sorted(path.iterdir(), key=lambda p: p.name):
            yield from entries(child, f"{arcname}/{child.name}", patterns)


def all_entries(job: dict) -> Iterator[tuple[Path, str]]:
    count = 0
    for root in job["paths"]:
        for entry in entries(root, root.name, job["exclude"]):
            count += 1
            yield entry
    if count == 0:
        fail("All archive entries were excluded")


def write_tar(job: dict, stream: BinaryIO) -> None:
    with tarfile.open(fileobj=stream, mode="w|", format=tarfile.PAX_FORMAT) as archive:
        for path, name in all_entries(job):
            archive.add(path, arcname=name, recursive=False)


def write_archive(job: dict, stream: BinaryIO) -> None:
    fmt = job["format"]
    level = job["compression_level"]
    if fmt == "tar":
        write_tar(job, stream)
    elif fmt == "tar.gz":
        with gzip.GzipFile(fileobj=stream, mode="wb", compresslevel=level) as compressed:
            write_tar(job, compressed)
    elif fmt == "tar.bz2":
        with bz2.BZ2File(stream, mode="w", compresslevel=level) as compressed:
            write_tar(job, compressed)
    elif fmt == "tar.xz":
        with lzma.LZMAFile(stream, mode="w", preset=level) as compressed:
            write_tar(job, compressed)
    elif fmt == "zip":
        with zipfile.ZipFile(
            stream, "w", compression=zipfile.ZIP_DEFLATED,
            compresslevel=level, allowZip64=True,
        ) as archive:
            for path, name in all_entries(job):
                archive.write(path, arcname=name)
    else:
        fail(f"Unsupported archive format: {fmt}")


def check_process(process: subprocess.Popen) -> None:
    code = process.wait()
    if code != 0:
        raise subprocess.CalledProcessError(code, process.args)


def encrypt_archive(job: dict, target: Path) -> None:
    # Age consumes the archive directly from stdin. No cleartext archive on disk.
    key = ["-r", job["recipient"]] if "recipient" in job else ["-R", str(job["recipient_file"])]
    args = ["age", *key, "-o", str(target)]
    with subprocess.Popen(args, stdin=subprocess.PIPE) as process:
        with process.stdin as stream:
            write_archive(job, stream)
        check_process(process)


def digest_file(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def remote_file(destination: str, filename: str) -> str:
    if destination.endswith(":"):
        return destination + filename
    return destination.rstrip("/") + "/" + filename


def verify_remote(remote: str, expected: str, retries: int) -> None:
    # Download the ciphertext as a stream; works even without a remote hash API.
    args = ["rclone", "cat", remote, "--retries", str(retries)]
    with subprocess.Popen(args, stdout=subprocess.PIPE) as process:
        with process.stdout as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
        check_process(process)
    if actual != expected:
        raise RuntimeError(f"SHA-256 mismatch: {remote}")


def publish(partial: Path, target: Path) -> None:
    """Publish a complete file without replacing an existing path."""
    if os.name == "nt":
        partial.rename(target)  # Windows rename fails if the destination exists.
        return
    try:
        target.hardlink_to(partial)
        return
    except OSError as error:
        if error.errno not in (errno.EPERM, errno.ENOTSUP, errno.ENOSYS):
            raise

    # FAT and some network volumes lack hard links. Reserve the name first.
    with target.open("xb"):
        pass
    try:
        partial.replace(target)
    except OSError:
        target.unlink(missing_ok=True)
        raise


def read_private_key() -> bytes:
    if sys.stdin.isatty():
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            try:
                value = getpass.getpass("Private age key (AGE-SECRET-KEY-...): ")
            except getpass.GetPassWarning:
                fail("Cannot hide private key input. Use --identity FILE.")
    else:
        value = input()
    key = value.strip()
    if not key.startswith("AGE-SECRET-KEY-") or len(key.splitlines()) != 1:
        fail("Expected a private age key. For a key file use --identity FILE.")
    return (key + "\n").encode("utf-8")


def decrypt(source: Path, identity: Path | None, output: Path | None) -> None:
    source = expand_path(source)
    if identity is not None:
        identity = expand_path(identity)
    if output is None:
        if source.suffix.lower() != ".age" or source.stem in (".", ".."):
            fail("Specify --output for input without a usable .age suffix")
        target = source.with_suffix("")
    else:
        target = expand_path(output)
    for path in (source, identity):
        if path is not None and not path.is_file():
            raise FileNotFoundError(f"File not found: {path}")
    if target.exists() or target.is_symlink():
        raise FileExistsError(f"Refusing to overwrite: {target}")

    secret = read_private_key() if identity is None else None
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".decrypt-", dir=target.parent) as staging:
        with tempfile.NamedTemporaryFile(dir=staging, delete=False) as stream:
            partial = Path(stream.name)
            identity_arg = str(identity) if identity is not None else "-"
            subprocess.run(["age", "-d", "-i", identity_arg, str(source)],
                           input=secret, stdout=stream, check=True)
        publish(partial, target)
    print(f"Decrypted archive: {target}")


def backup(name: str, job: dict) -> None:
    directory = job["output_dir"]
    directory.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H-%M-%SZ")
    stem = f"{name}_{timestamp}"
    if job["destinations"]:
        # Local copies can be removed after upload, so a local counter is insufficient.
        stem += f"_{os.urandom(4).hex()}"
    print(f"[{name}] Creating encrypted archive", flush=True)
    with tempfile.TemporaryDirectory(prefix=".backup-", dir=directory) as staging:
        partial = Path(staging) / "archive.age"
        encrypt_archive(job, partial)
        number = 1
        while True:
            suffix = "" if number == 1 else f"_{number}"
            filename = f"{stem}{suffix}.{job['format']}.age"
            target = directory / filename
            try:
                publish(partial, target)
                break
            except FileExistsError:
                number += 1
    print(f"[{name}] Created: {target}", flush=True)

    expected = digest_file(target) if job["verify"] and job["destinations"] else None
    for destination in job["destinations"]:
        remote = remote_file(destination, filename)
        print(f"[{name}] Uploading to {remote}", flush=True)
        subprocess.run(
            ["rclone", "copyto", str(target), remote, "--immutable",
             "--retries", str(job["retries"])],
            check=True,
        )
        if expected is not None:
            print(f"[{name}] Verifying SHA-256: {remote}", flush=True)
            verify_remote(remote, expected, job["retries"])
    # On error the exception interrupts execution before this line; keep the archive.
    if not job["keep_local"]:
        target.unlink()
    print(f"[{name}] Complete", flush=True)


def select_jobs(jobs: dict[str, dict], names: list[str]) -> list[tuple[str, dict]]:
    names = names or [name for name, job in jobs.items() if job["enabled"]]
    if not names:
        fail("No enabled backup jobs")
    if len(set(names)) != len(names):
        fail("Duplicate job names")
    selected = []
    for name in names:
        if name not in jobs:
            fail(f"Unknown backup job: {name}")
        if not jobs[name]["enabled"]:
            fail(f"Backup job is disabled: {name}")
        selected.append((name, jobs[name]))
    return selected


def require_tools(selected: list[tuple[str, dict]]) -> None:
    if shutil.which("age") is None:
        raise FileNotFoundError("age not found on PATH")
    if any(job["destinations"] for _, job in selected) and shutil.which("rclone") is None:
        raise FileNotFoundError("rclone not found on PATH")


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(description=__doc__)
    root.add_argument("--config", type=Path,
                      help="TOML or JSON file (default: config.toml next to the script)")
    commands = root.add_subparsers(dest="command", required=True)
    run = commands.add_parser("backup", help="run jobs, prompting for any unconfigured public key")
    keys = run.add_mutually_exclusive_group()
    keys.add_argument("--ask-recipient", action="store_true",
                      help="prompt once, overriding configured recipient files")
    keys.add_argument("--recipient", metavar="KEY", help="use a public age recipient directly")
    keys.add_argument(
        "--recipient-file", type=Path, metavar="PATH",
        help="override the public Age recipient file for every selected job",
    )
    run.add_argument("names", nargs="*", metavar="JOB")
    dec = commands.add_parser("decrypt", help="decrypt a local archive without extracting it")
    dec.add_argument("archive", type=Path, help="encrypted file")
    dec.add_argument("-i", "--identity", type=Path, help="private age identity file (default: prompt for the private key)")
    dec.add_argument("-o", "--output", type=Path, help="new file (default: strip .age)")
    config = commands.add_parser("config", help="inspect and validate configuration")
    actions = config.add_subparsers(dest="action", required=True)
    inspect = actions.add_parser("show", help="show effective settings as JSON")
    inspect.add_argument("name", nargs="?", metavar="JOB")
    actions.add_parser("validate", help="validate configuration and enabled job paths")
    return root


def main() -> None:
    args = parser().parse_args()
    config = args.config or Path(__file__).resolve().with_name("config.toml")
    if args.command == "decrypt":
        require_tools([])
        identity = args.identity
        if identity is None and (args.config is not None or config.is_file()):
            identity = read_config(config).get("decrypt", {}).get("identity_file")
        decrypt(args.archive, identity, args.output)
        return
    jobs = load_config(config)
    if args.command == "config":
        if args.action == "show":
            if args.name is not None and args.name not in jobs:
                fail(f"Unknown backup job: {args.name}")
            settings = jobs if args.name is None else jobs[args.name]
            print(json.dumps(settings, indent=2, ensure_ascii=False, default=str))
        else:
            for name, job in jobs.items():
                if job["enabled"]:
                    preflight(name, job)
            print("Configuration is valid.")
        return

    selected = select_jobs(jobs, args.names)
    require_tools(selected)
    if args.recipient_file is not None:
        recipient = expand_path(args.recipient_file)
        for _, job in selected:
            job["recipient_file"] = recipient
    elif args.ask_recipient or args.recipient is not None:
        for _, job in selected:
            job["recipient_file"] = None
    for name, job in selected:
        preflight(name, job)

    missing = [name for name, job in selected if job["recipient_file"] is None]
    if missing:
        key = args.recipient
        if key is None:
            key = input(f"Public age recipient for {', '.join(missing)} (age1...): ")
        key = key.strip()
        if not key or len(key.splitlines()) != 1 or "PRIVATE KEY" in key or "AGE-SECRET-KEY" in key:
            fail("Expected one public age recipient")
        for name in missing:
            jobs[name]["recipient"] = key
    for name, job in selected:
        backup(name, job)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError, RuntimeError) as error:
        raise SystemExit(f"Error: {error}") from None
    except EOFError:
        raise SystemExit("Error: no key or key file provided") from None
