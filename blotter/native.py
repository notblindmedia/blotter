"""Parts of Blotter that are native code (.pyd files) without a code signature, and what happens when Windows won't
load one.

Smart App Control (or another application-control policy) can refuse such a file, for good or only for a while (it
asks Microsoft's cloud about each file). Blotter can't change that. So every check that needs one of these parts loads
it only when it runs (load() below), and when Windows says no, that check fails closed with a plain reason: never a
crash, and never "No known detections" for a file that wasn't fully checked. Blotter's own web page needs one such
part too (pydantic_core, for FastAPI); without it Blotter can't start and __main__ says so in plain words.
Settings shows which parts Windows blocks (app.py runs probe() in a separate process: PROBE_COMMAND).
"""

import importlib
import os
import re

# aiohttp (VirusTotal) and the parts it brings have their own pure-Python versions: use those, so these .pyd files
# are never loaded at all. Set here because blotter/__init__.py runs this before anything else is imported.
PURE_PYTHON = ("AIOHTTP_NO_EXTENSIONS", "MULTIDICT_NO_EXTENSIONS", "YARL_NO_EXTENSIONS", "FROZENLIST_NO_EXTENSIONS",
               "PROPCACHE_NO_EXTENSIONS")

# The parts a check loads when it runs: module -> what it does, in plain words.
PARTS = {
    "py7zr": "the 7z reader (7z archives, and the store Blotter keeps its YARA rules in)",
    "yara": "the YARA engine",
    "cryptography": "the signature check for updates and intel packs",
    "msoffcrypto": "the reader for password-locked Office files",
    "capa": "the deep check (capa)",
    "pydantic_core": "Blotter's own web page",
}
# What probe() imports for each part: the module that pulls in its native files.
PROBE = {"py7zr": "py7zr", "yara": "yara", "cryptography": "cryptography.hazmat.primitives.asymmetric.ed25519",
         "msoffcrypto": "msoffcrypto", "capa": "capa.main", "pydantic_core": "pydantic_core"}
WINDOWS_SAYS = "Application Control policy has blocked this file"
BLOCKED_ERROR = 4551  # ERROR_SYSTEM_INTEGRITY_POLICY_VIOLATION
_FILE = re.compile(r"while importing (\w+)")
PROBE_CODE = "import json, blotter.native as n; print(json.dumps(n.probe()))"


def pure_python() -> None:
    for name in PURE_PYTHON:
        os.environ[name] = "1"


def blocked_by_windows(error: BaseException) -> bool:
    seen = set()
    while error is not None and id(error) not in seen:
        seen.add(id(error))
        if getattr(error, "winerror", None) == BLOCKED_ERROR or WINDOWS_SAYS in str(error):
            return True
        error = error.__cause__ or error.__context__
    return False


def _file(error: BaseException) -> str:
    seen = set()
    while error is not None and id(error) not in seen:
        seen.add(id(error))
        m = _FILE.search(str(error))
        if m:
            return m.group(1)
        error = error.__cause__ or error.__context__
    return ""


def blocked_text(part: str, file: str = "") -> str:
    detail = f" ({file})" if file else ""
    return (f"Windows blocked part of Blotter: {part}{detail}. Smart App Control or a similar Windows setting decides "
            "that, sometimes only for a while, so this wasn't checked. Try again later; don't switch Smart App Control "
            "off for Blotter.")


def blocked_in(output: str) -> str | None:
    """For a program Blotter ran (capa): None if Windows didn't block anything, else the blocked file's name ("" when
    the output doesn't say which)."""
    if WINDOWS_SAYS not in output:
        return None
    m = _FILE.search(output)
    return m.group(1) if m else ""


class Missing(ImportError):
    """A part couldn't load. str() is the plain reason the card shows."""

    def __init__(self, module: str, error: BaseException):
        self.module = module
        self.part = PARTS.get(module, module)
        self.blocked = blocked_by_windows(error)
        self.file = _file(error)
        detail = f" ({self.file})" if self.file else ""
        if self.blocked:
            text = blocked_text(self.part, self.file)
        else:
            text = (f"Part of Blotter couldn't load: {self.part}{detail}, so this wasn't checked. Unpack Blotter's "
                    f"release zip again ({type(error).__name__}: {str(error)[:120]}).")
        super().__init__(text, name=module)

    def details(self) -> dict:
        return {"part": self.module, "blocked_by_windows": self.blocked, **({"file": self.file} if self.file else {})}


def start_failed(error: BaseException) -> str:
    """What Blotter's window says when its own web page can't load."""
    file = _file(error)
    if blocked_by_windows(error):
        return (f"Blotter can't start: Windows blocked part of it ({file or 'a .pyd file'}). Smart App Control "
                "or a similar Windows setting decides that, sometimes only for a while. Try again in a few "
                "minutes; don't switch Smart App Control off for Blotter. If it keeps happening, send a "
                "screenshot to the person who gave you Blotter.")
    return (f"Blotter can't start: part of it couldn't load ({type(error).__name__}: {str(error)[:160]}). Unpack "
            "Blotter's release zip again.")


def load(module: str):
    """import module, or raise Missing with a plain reason (also for a module whose own import fails)."""
    try:
        return importlib.import_module(module)
    except Missing:
        raise
    except ImportError as e:
        raise Missing(module.split(".")[0], e) from e


def warn() -> None:
    """setup.bat: a few plain lines when Windows won't load some parts right now; nothing when all is well."""
    found = probe()
    if not found:
        return
    print("  Windows won't load some of Blotter's parts right now:")
    for p in found:
        how = "blocked by Windows" if p["blocked_by_windows"] else "missing or damaged"
        print(f"   - {p['what']}" + (f" ({p['file']})" if p.get("file") else "") + f": {how}")
    print("  Checks that need these will answer \"Couldn't fully check\". Smart App Control sometimes")
    print("  blocks a part only for a while; Settings shows what is blocked now. Don't unblock anything")
    print("  or switch a setting off; if it stays, send a screenshot to the person who gave you Blotter.")
    print()


def probe() -> list[dict]:
    """Try every part here; one entry for each that doesn't load."""
    out = []
    for module, target in PROBE.items():
        try:
            load(target)
        except Missing as e:
            out.append({**e.details(), "what": e.part})
        except Exception as e:  # a part that crashes on import counts as missing too
            out.append({"part": module, "blocked_by_windows": False, "what": PARTS[module],
                        "error": f"{type(e).__name__}"})
    return out

