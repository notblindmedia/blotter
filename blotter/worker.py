"""Runs one check on one file in a separate Python process, so a file built to crash or hang
a parser can only take down that process, never Blotter itself.

Checks that parse the file (SANDBOX = True, the default) run inside a Windows AppContainer
(sandbox.py): no network, and no access to anything but the one file and its own work folder.
Checks that only hand the file to an antivirus engine (Defender, ClamAV) run as a normal worker.

Each run gets its own work folder in %LOCALAPPDATA%\\Blotter\\incoming. The runner writes
request.json there ({"module", "path", "name", "sha256", "password"}), starts
    python -I -B -c BOOT <request.json>
and reads result.json ({"findings": [...]} or {"error": "..."}). -I (isolated mode) keeps Python from
loading anything from the current folder or user settings; -B stops it writing cache files.
Programs the archive check found inside an archive wait in the work folder as sign/<n>.exe for Windows'
signature check, which can't run inside the sandbox; sign_inside() runs it here, reading them only.
The work folder, with the request in it, is deleted afterwards.
"""

import importlib
import json
import os
import re
import shutil
import site
import sys
import threading
import time
import uuid
from pathlib import Path

from . import config, native, procs, sandbox
from .findings import ERROR, LEVELS, NOTE, UNCHECKED, Finding

PREFIX = "blotter.checks."
# Where Blotter's code and packages are. Worked out once in Blotter itself and handed down
# (BLOTTER_PATHS), because inside the sandbox Python is the private runtime copy without the packages.
if os.environ.get("BLOTTER_PATHS"):
    PATHS = json.loads(os.environ["BLOTTER_PATHS"])
else:
    PATHS = [str(config.ROOT), *(p for p in site.getsitepackages() if p.lower().endswith("site-packages"))]
BOOT = f"import sys; sys.path[:0] = {PATHS!r}; import blotter.worker as w; w.main()"
# Seconds for the signature checks of programs inside an archive, after the worker is done. A check only starts with
# program.SIGNATURE_TIMEOUT left, so a slow one can't run past the runner's backstop and cost the archive's findings.
SIGN_TIME = 60
_SIGN_NAME = re.compile(r"sign/\d{1,3}\.exe")


def command(request_file=None, sandboxed=False) -> list[str]:
    python = sandbox.python() if sandboxed else sys.executable
    return [python, "-I", "-B", "-c", BOOT] + ([str(request_file)] if request_file else [])


def module_command(module: str, args: list[str]) -> list[str]:
    """Run a package's command line (capa) the same way, from inside a worker: `python -m module args`."""
    code = (f"import sys, runpy; sys.path[:0] = {PATHS!r}; sys.argv = [{module!r}] + sys.argv[1:]; "
            f"runpy.run_module({module!r}, run_name='__main__')")
    return [sys.executable, "-I", "-B", "-c", code, *args]


def _env(workdir: Path) -> dict:
    return {**os.environ, "TEMP": str(workdir), "TMP": str(workdir), "BLOTTER_HOME": str(config.HOME),
            "BLOTTER_WORK": str(workdir), "BLOTTER_PATHS": json.dumps(PATHS)}


class Cancelled(Exception):
    """The check was stopped because Blotter is closing."""


def read_progress(workdir: Path) -> dict | None:
    """How far a running check says it has got. It comes from inside the sandbox, so only two small numbers count."""
    try:
        with open(workdir / config.PROGRESS_FILE, "rb") as f:
            data = json.loads(f.read(200))
        files, size = data["files"], data["bytes"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if type(files) is not int or type(size) is not int or not (0 <= files <= 10 ** 6 and 0 <= size <= 10 ** 13):
        return None
    return {"files": files, "bytes": size}


def _watch_progress(workdir: Path, tell, stop: threading.Event) -> None:
    while not stop.wait(1.0):
        found = read_progress(workdir)
        if found:
            tell(found)


def run(module: str, path, name, sha256, timeout: float, sandboxed=True, password=None, priority=None, cancel=None,
        progress=None):
    """Run module.scan(path) in a worker. Returns a list of Findings or raises TimeoutError / RuntimeError /
    Cancelled. `priority` (procs.BELOW_NORMAL) holds for the worker and what it starts (capa). `progress` is called
    with read_progress()'s answer while it runs."""
    workdir = config.INCOMING / f"work-{uuid.uuid4().hex}"
    workdir.mkdir(parents=True)
    stop_watching = threading.Event()
    if progress:
        threading.Thread(target=_watch_progress, args=(workdir, progress, stop_watching), daemon=True).start()
    try:
        request = workdir / "request.json"
        request.write_text(json.dumps({"module": module, "path": str(path), "name": name, "sha256": sha256,
                                       "password": password, "time_limit": timeout}), encoding="utf-8")
        start = time.monotonic()
        if sandboxed:
            sandbox.prepare()
            if sandbox.mode() == "appcontainer" and Path(path).exists():
                sandbox.grant(path, sandbox.sid())  # the one file this check may read
            code = sandbox.run(command(request, sandboxed=True), workdir, _env(workdir), timeout,
                               memory_limit=config.WORKER_MEMORY, priority=priority, cancel=cancel)
            err = b""
        else:
            code, _, err = procs.run(command(request), timeout=timeout, memory_limit=config.WORKER_MEMORY,
                                     env=_env(workdir), priority=priority, cancel=cancel)
        if cancel is not None and cancel.is_set():
            raise Cancelled()
        if code is None:
            raise TimeoutError(f"after {time.monotonic() - start:.0f} s")
        result = workdir / "result.json"
        if not result.is_file():
            tail = err.decode("utf-8", "replace").strip().splitlines()[-1:] or [f"exit code {code}"]
            raise RuntimeError(f"the worker stopped without an answer ({tail[0][:200]})")
        answer = json.loads(result.read_text(encoding="utf-8"))
        if "error" in answer:
            raise RuntimeError(answer["error"])
        findings = [Finding.from_dict(d) for d in answer["findings"]]
        return sign_inside(findings, workdir, cancel)
    finally:
        stop_watching.set()
        shutil.rmtree(workdir, ignore_errors=True)


def sign_inside(findings, workdir: Path, cancel=None) -> list[Finding]:
    """Replace each "sign_later" finding with Windows' signature check of that copy. The worker named the copy, so
    only a plain file sign/<n>.exe directly in this work folder is checked; anything else stays unchecked."""
    from .analyze import program
    out = []
    deadline = time.monotonic() + SIGN_TIME
    folder = (workdir / "sign").resolve()
    for f in findings:
        rel = f.details.get("sign_later")
        if not rel:
            out.append(f)
            continue
        scope = str(f.details.get("scope") or "")
        copy = workdir / str(rel)
        ok = (isinstance(rel, str) and _SIGN_NAME.fullmatch(rel) and not copy.is_symlink() and copy.is_file()
              and copy.resolve().parent == folder)
        out_of_time = deadline - time.monotonic() < program.SIGNATURE_TIMEOUT
        if not ok or out_of_time or (cancel is not None and cancel.is_set()):
            out.append(Finding(f.check, NOTE, f"Inside the archive, {scope}: Windows couldn't check its signature "
                                              "this time.", {"scope": scope}))
            continue
        for found in program.signature_findings(f.check, copy, {"scope": scope}):
            found.text = f"Inside the archive, {scope}: {found.text}"
            out.append(found)
    return out


def main() -> None:
    request_file = Path(sys.argv[1])
    sys.stdout = sys.stderr  # nothing goes to stdout; the answer is result.json
    try:
        request = json.loads(request_file.read_text(encoding="utf-8"))
        module_name = request["module"]
        if not module_name.startswith(PREFIX) or not module_name[len(PREFIX):].isidentifier():
            raise ValueError("not a Blotter check")
        from . import hashing
        hashing.remember(request["path"], request["sha256"], request.get("name"), request.get("password"))
        if request.get("time_limit"):  # a check that runs a program of its own (capa) stops it before this
            os.environ["BLOTTER_TIME_LIMIT"] = str(int(request["time_limit"]))
        module = importlib.import_module(module_name)
        try:
            findings = module.scan(request["path"])
        except native.Missing as e:  # Windows blocked a part this check needs: fail closed, in plain words
            findings = [Finding(module.ID, ERROR, str(e), e.details(), [UNCHECKED])]
        if not all(isinstance(f, Finding) and f.level in LEVELS for f in findings):
            raise ValueError("bad findings")
        answer = {"findings": [f.to_dict() for f in findings]}
    except Exception as e:  # report, don't crash: the runner turns this into "Couldn't check"
        answer = {"error": f"{type(e).__name__}: {e}"[:300]}
    (request_file.parent / "result.json").write_text(json.dumps(answer), encoding="utf-8")
    os._exit(0)  # skip slow interpreter shutdown (capa and vivisect leave a lot behind)
