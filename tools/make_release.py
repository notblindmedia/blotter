"""Build a release zip and its manifest here, to be signed on the signing PC (tools\\sign-release).

    .venv\\Scripts\\python tools\\make_release.py [--out FOLDER]

- Only committed files go in (git archive of HEAD), so STATUS.md, .venv and unsaved work stay out. Refuses
  while tracked files have uncommitted changes, or if a private-looking file (STATUS.md, keys) would go in.
- Left out: the tests and the developer tools (release, intel pack, signing kit).
- Ships its own Python, so the person installing needs no Python, pip or PyPI: python\\ is the official embeddable
  Python (tools\\python-embed.txt, checksum checked) with every package of requirements.txt installed into it here
  (checksums checked, ready-made packages only). Its ._pth lists the standard library, the app and site-packages.
- Reproducible: the same commit gives the same bytes (sorted names, the commit's date on every file, .pyc files that
  don't depend on dates or on this PC's paths).
- The manifest blotter-X.Y.Z.json names the version, commit, the zip's size and SHA-256, and what changed
  (the section for this version in CHANGES.txt). This PC never signs it: the release key isn't here.
"""

import argparse
import hashlib
import io
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import zipfile
from email.parser import BytesParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LEFT_OUT = ("tests/", "docs/", "tools/sign-release/", "tools/make_release.py", "tools/intel_pack.py", "tools/python-embed.txt",
            ".gitignore", ".gitattributes")
PRIVATE = re.compile(r"(^|/)(STATUS\.md|\.env)$|\.(pem|key|p12|pfx)$", re.IGNORECASE)
PYTHON = (3, 13)
# Where python.exe looks for code: the standard library, its own .pyd files, the app, its packages. Nothing else: no
# current folder, no PYTHONPATH, no registry. (A ._pth also switches on isolated mode.)
PTH = "python313.zip\r\n.\r\n..\r\nLib\\site-packages\r\n"
LONGEST_PATH = 190  # inside the Blotter folder; Windows stops at 260 and Extract All's folders take their share
COMPILE = """
import compileall, py_compile, sys
for folder, shown in zip(sys.argv[1::2], sys.argv[2::2]):
    compileall.compile_dir(folder, ddir=shown, quiet=2, invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
"""


class ReleaseError(Exception):
    pass


def git(repo: Path, *args) -> bytes:
    done = subprocess.run(["git", "-C", str(repo), *args], capture_output=True)
    if done.returncode:
        raise ReleaseError(f"git {' '.join(args)} failed: {done.stderr.decode(errors='replace').strip()}")
    return done.stdout


def changes(text: str, version: str) -> list[str]:
    """The '- ' lines under the line that is just `version` in CHANGES.txt."""
    out, inside = [], False
    for line in text.splitlines():
        if inside and line.startswith("  ") and line.strip() and out:
            out[-1] += " " + line.strip()  # a note going on over several lines
        elif inside and line.startswith("- "):
            out.append(line[2:].strip())
        elif re.fullmatch(r"\S+", line) and not line.startswith("-"):
            inside = line == version
    return out


def embed_pin(text: str) -> tuple[str, str]:
    """The (address, SHA-256) in tools\\python-embed.txt."""
    pin = dict(line.split(" = ", 1) for line in text.splitlines() if " = " in line and not line.startswith("#"))
    if not pin.get("url", "").startswith("https://www.python.org/") or not re.fullmatch(r"[0-9a-f]{64}", pin.get("sha256", "")):
        raise ReleaseError("tools\\python-embed.txt doesn't name an address on python.org and a SHA-256")
    return pin["url"], pin["sha256"]


def embed_zip(url: str, sha256: str, cache: Path) -> bytes:
    """The embeddable Python: kept in cache once fetched, and checked against the pin every time."""
    path = cache / url.rsplit("/", 1)[-1]
    if not path.is_file():
        cache.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(url, timeout=120) as response:
            path.write_bytes(response.read())
    body = path.read_bytes()
    if hashlib.sha256(body).hexdigest() != sha256:
        raise ReleaseError(f"{path} doesn't match the checksum in tools\\python-embed.txt")
    return body


def _tree(folder: Path, prefix: str) -> dict[str, bytes]:
    return {prefix + p.relative_to(folder).as_posix(): p.read_bytes() for p in folder.rglob("*") if p.is_file()}


def _forget_launchers(packages: Path) -> None:
    """Take the deleted launchers out of each package's list of files: their checksums differ on every build."""
    for record in packages.glob("*.dist-info/RECORD"):
        lines = record.read_bytes().splitlines(keepends=True)
        record.write_bytes(b"".join(line for line in lines if not line.startswith(b"../../bin/")))


def _licence(meta) -> str:
    for text in (meta.get("License-Expression"), (meta.get("License") or "").split("\n")[0][:70]):
        if text and text.strip().upper() != "UNKNOWN":
            return text.strip()
    return "; ".join(c.split("::")[-1].strip() for c in meta.get_all("Classifier", []) if c.startswith("License"))


def third_party(packages: Path) -> bytes:
    """THIRD-PARTY.txt: each package's licence and source. One that declares no licence can't be handed on."""
    lines = ["Blotter's python folder holds these parts by other people. Each one's licence text is in",
             r"python\Lib\site-packages\<name>-<version>.dist-info; Python's own is python\LICENSE.txt.", "",
             f"Python {PYTHON[0]}.{PYTHON[1]}, PSF-2.0, https://www.python.org/downloads/source/"]
    for info in sorted(packages.glob("*.dist-info"), key=lambda p: p.name.lower()):
        meta = BytesParser().parsebytes((info / "METADATA").read_bytes())
        licence = _licence(meta)
        if not licence:
            raise ReleaseError(f"{meta['Name']} declares no licence, so it can't go in a release")
        lines.append(f"{meta['Name']} {meta['Version']}, {licence}, "
                     f"https://pypi.org/project/{meta['Name']}/{meta['Version']}/")
    return ("\r\n".join(lines) + "\r\n").encode("utf-8")


def python_folder(files: dict[str, bytes]) -> dict[str, bytes]:
    """python\\ for the zip, plus .pyc files for Blotter's own code (workers run with -B and can't write any)."""
    if sys.version_info[:2] != PYTHON:
        raise ReleaseError(f"run this with Python {PYTHON[0]}.{PYTHON[1]}, which the packages are pinned for")
    url, sha256 = embed_pin((ROOT / "tools" / "python-embed.txt").read_text(encoding="utf-8"))
    sys.path.insert(0, str(ROOT))
    from blotter import config
    body = embed_zip(url, sha256, config.HOME / "build-cache")
    with tempfile.TemporaryDirectory(prefix="blotter-build-") as tmp:
        work = Path(tmp)
        python, app = work / "python", work / "app"
        with zipfile.ZipFile(io.BytesIO(body)) as z:
            z.extractall(python)
        (python / "python313._pth").write_bytes(PTH.encode("ascii"))
        packages = python / "Lib" / "site-packages"
        (work / "requirements.txt").write_bytes(files["requirements.txt"])
        done = subprocess.run([sys.executable, "-m", "pip", "install", "--disable-pip-version-check", "--no-input",
                               "--no-compile", "--require-hashes", "--only-binary=:all:", "--no-deps",
                               "--target", str(packages), "-r", str(work / "requirements.txt")], capture_output=True)
        if done.returncode:
            raise ReleaseError("pip failed: " + done.stderr.decode(errors="replace").strip()[-400:])
        shutil.rmtree(packages / "bin", ignore_errors=True)  # launchers that name this PC's Python; Blotter uses none
        _forget_launchers(packages)
        for name, data in files.items():
            if name.startswith("blotter/") and name.endswith(".py"):
                (app / name).parent.mkdir(parents=True, exist_ok=True)
                (app / name).write_bytes(data)
        done = subprocess.run([str(python / "python.exe"), "-I", "-c", COMPILE, str(packages), "Lib/site-packages",
                               str(app / "blotter"), "blotter"], capture_output=True)
        if done.returncode:
            raise ReleaseError("compiling failed: " + done.stderr.decode(errors="replace").strip()[-400:])
        added = {**_tree(python, "python/"), **{k: v for k, v in _tree(app, "").items() if k.endswith(".pyc")},
                 "THIRD-PARTY.txt": third_party(packages)}
    if not any(k.startswith("blotter/") for k in added):
        raise ReleaseError("Blotter's own code didn't compile")
    home = str(Path.home()).encode()
    leaks = [k for k, v in added.items() if home in v or home.lower() in v]
    if leaks:
        raise ReleaseError(f"{leaks[0]} names this PC's user folder, and {len(leaks) - 1} more")
    return added


def build(repo: Path, out: Path | None = None, extra=None) -> dict:
    """Write blotter-X.Y.Z.zip and blotter-X.Y.Z.json into out; returns the manifest. extra(files) gives more files
    for the zip (python_folder)."""
    if git(repo, "status", "--porcelain", "--untracked-files=no").strip():
        raise ReleaseError("tracked files have uncommitted changes; commit them first")
    init = git(repo, "show", "HEAD:blotter/__init__.py").decode("utf-8")
    version = re.search(r'__version__ = "(\d+\.\d+\.\d+)"', init)
    if not version:
        raise ReleaseError("blotter/__init__.py has no __version__")
    version = version.group(1)
    notes = changes(git(repo, "show", "HEAD:CHANGES.txt").decode("utf-8"), version)
    if not notes:
        raise ReleaseError(f"CHANGES.txt has no section for {version}")
    commit = git(repo, "rev-parse", "HEAD").decode().strip()
    stamp = int(git(repo, "log", "-1", "--format=%ct", "HEAD").decode().strip())
    date = time.gmtime(max(stamp, 315532800))[:6]  # zip dates start in 1980
    prefix = f"blotter-{version}/"
    files = {}
    with tarfile.open(fileobj=io.BytesIO(git(repo, "archive", "--format=tar", "HEAD"))) as tar:
        for member in tar.getmembers():
            if not member.isfile() or member.name.startswith(LEFT_OUT):
                continue
            if PRIVATE.search(member.name):
                raise ReleaseError(f"{member.name} looks private and must never be in a release")
            files[member.name] = tar.extractfile(member).read()
    if extra:
        files.update(extra(files))
    longest = max(files, key=len)
    if len(longest) > LONGEST_PATH:
        raise ReleaseError(f"{longest} is too long a path for Windows' Extract All")
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        for name in sorted(files):
            info = zipfile.ZipInfo(prefix + name, date_time=date)
            info.external_attr = 0o644 << 16
            info.create_system = 0
            z.writestr(info, files[name], compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    body = data.getvalue()
    manifest = {"kind": "blotter-release", "format": 1, "version": version, "commit": commit,
                "zip": f"blotter-{version}.zip", "size": len(body), "sha256": hashlib.sha256(body).hexdigest(),
                "changes": notes}
    if out is None:
        sys.path.insert(0, str(ROOT))
        from blotter import config
        out = config.HOME / "releases" / version
    out.mkdir(parents=True, exist_ok=True)
    (out / manifest["zip"]).write_bytes(body)
    (out / f"blotter-{version}.json").write_bytes((json.dumps(manifest, indent=2) + "\n").encode("utf-8"))
    manifest["folder"] = str(out)
    return manifest


def main(argv) -> int:
    parser = argparse.ArgumentParser(description="Build a Blotter release zip and manifest (unsigned).")
    parser.add_argument("--out", type=Path, help="folder for the zip and manifest")
    args = parser.parse_args(argv)
    try:
        m = build(ROOT, args.out, python_folder)
    except ReleaseError as e:
        print(f"Release not built: {e}.")
        return 1
    print(f"Blotter {m['version']} (commit {m['commit'][:12]}), {len(m['changes'])} change notes.")
    print(f"  {m['folder']}\\{m['zip']}  {m['size']:,} bytes")
    print(f"  SHA-256 {m['sha256']}")
    print(f"  {m['folder']}\\blotter-{m['version']}.json  (the manifest to sign)")
    print("Next: copy both files to the main PC, drag the .json onto sign-release.bat, bring back the .json.sig.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
