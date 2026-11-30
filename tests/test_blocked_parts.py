"""Smart App Control (or another Windows application-control policy) can refuse to load Blotter's unsigned .pyd files,
sometimes only for a while. Each test makes Python fail the way it does then ("DLL load failed while importing ...:
An Application Control policy has blocked this file.") and checks that Blotter fails closed in plain words: never a
crash, never "No known detections", never an update or intel pack without its signature checked."""

import contextlib
import hashlib
import importlib.abc
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from blotter import config, intel, native, selfupdate, signing, vault, worker
from blotter.checks import archive, yara_rules
from blotter.findings import CLEAR, ERROR, UNCHECKED, Finding
from blotter.runner import Runner
from blotter.verdict import decide
from tests.test_runner_app import copy_file, fake_check, wait_done
from tests.test_session import client_for, make_app

ROOT = Path(__file__).resolve().parent.parent
WINDOWS = "DLL load failed while importing {}: An Application Control policy has blocked this file."
ENGINE_RAN = Finding("clamav", CLEAR, "ClamAV found nothing.")


class _Blocker(importlib.abc.MetaPathFinder):
    def __init__(self, names, file):
        self.names, self.file = set(names), file

    def find_spec(self, name, path=None, target=None):
        if any(name == n or name.startswith(n + ".") for n in self.names):
            raise ImportError(WINDOWS.format(self.file), name=name)
        return None


@contextlib.contextmanager
def blocked(*names, file="_bcj"):
    """While inside, importing any of these packages fails as if Windows blocked its .pyd file."""
    def ours(key):
        return any(key == n or key.startswith(n + ".") for n in names)
    saved = {k: v for k, v in sys.modules.items() if ours(k)}
    for k in saved:
        del sys.modules[k]
    finder = _Blocker(names, file)
    sys.meta_path.insert(0, finder)
    try:
        yield
    finally:
        sys.meta_path.remove(finder)
        for k in [k for k in sys.modules if ours(k)]:
            del sys.modules[k]
        sys.modules.update(saved)


def put(name, data: bytes) -> Path:
    path = Path(tempfile.mkdtemp()) / name
    path.write_bytes(data)
    return path


def seven_zip(files: dict) -> bytes:
    import py7zr
    path = Path(tempfile.mkdtemp()) / "a.7z"
    with py7zr.SevenZipFile(path, "w") as z:
        for name, data in files.items():
            z.writestr(data, name)
    return path.read_bytes()


class MissingTests(unittest.TestCase):
    def test_a_windows_block_is_named_in_plain_words(self):
        with blocked("py7zr"):
            with self.assertRaises(native.Missing) as caught:
                native.load("py7zr")
        e = caught.exception
        self.assertTrue(e.blocked)
        self.assertEqual(e.file, "_bcj")
        self.assertTrue(str(e).startswith("Windows blocked part of Blotter: the 7z reader"))
        self.assertIn("(_bcj)", str(e))
        self.assertEqual(e.details(), {"part": "py7zr", "blocked_by_windows": True, "file": "_bcj"})
        self.assertIsInstance(e, ImportError, "load_checks() still treats it as a part that couldn't load")

    def test_a_missing_file_says_unpack_again(self):
        e = native.Missing("yara", ImportError("No module named 'yara'"))
        self.assertFalse(e.blocked)
        self.assertIn("Unpack Blotter's release zip again", str(e))

    def test_the_winerror_alone_counts_too(self):
        error = OSError(None, "x")
        error.winerror = native.BLOCKED_ERROR
        try:
            raise ImportError("DLL load failed") from error
        except ImportError as e:
            self.assertTrue(native.blocked_by_windows(e))

    def test_blocked_in_reads_a_programs_output(self):
        self.assertIsNone(native.blocked_in("Traceback ...\nValueError: x"))
        self.assertEqual(native.blocked_in("ImportError: " + WINDOWS.format("flirt")), "flirt")


class ArchiveTests(unittest.TestCase):
    def test_a_7z_is_couldnt_fully_check_when_its_reader_is_blocked(self):
        data = seven_zip({"readme.txt": b"hello"})
        with blocked("py7zr"):
            found = archive.scan(put("a.7z", data))
        texts = [f.text for f in found]
        self.assertTrue(any(t.startswith("Windows blocked part of Blotter: the 7z reader") for t in texts), texts)
        self.assertEqual(decide(found + [ENGINE_RAN])["verdict"], "couldnt_fully_check")

    def test_a_7z_inside_a_zip_says_where(self):
        from tests import samples
        data = samples.zip_of({"inner.7z": seven_zip({"a.txt": b"x"}), "b.txt": b"plain"})
        with blocked("py7zr"):
            found = archive.scan(put("outer.zip", data))
        inner = [f for f in found if f.details.get("scope") == "inner.7z" and f.details.get("blocked_by_windows")]
        self.assertTrue(inner, [f.text for f in found])
        self.assertIn(UNCHECKED, inner[0].signals)
        self.assertEqual(decide(found + [ENGINE_RAN])["verdict"], "couldnt_fully_check")

    def test_the_same_7z_is_read_when_nothing_is_blocked(self):
        found = archive.scan(put("a.7z", seven_zip({"readme.txt": b"hello"})))
        self.assertFalse(any("Windows blocked" in f.text for f in found))


class YaraTests(unittest.TestCase):
    def run_worker(self, module, path):
        work = Path(tempfile.mkdtemp())
        request = work / "request.json"
        request.write_text(json.dumps({"module": module, "path": str(path), "name": "x.txt",
                                       "sha256": hashlib.sha256(Path(path).read_bytes()).hexdigest()}))
        stdout = sys.stdout
        try:
            with mock.patch.object(sys, "argv", ["w", str(request)]), mock.patch.object(os, "_exit"):
                worker.main()
        finally:
            sys.stdout = stdout
        return json.loads((work / "result.json").read_text())

    def test_blocked_yara_engine_fails_closed_through_the_worker(self):
        with blocked("yara", file="yara"):
            answer = self.run_worker("blotter.checks.yara_rules", put("x.txt", b"hello"))
        [f] = [Finding.from_dict(d) for d in answer["findings"]]
        self.assertEqual((f.check, f.level), ("yara", ERROR))
        self.assertIn(UNCHECKED, f.signals)
        self.assertIn("the YARA engine", f.text)
        self.assertEqual(decide([f, ENGINE_RAN])["verdict"], "couldnt_fully_check")

    def test_blocked_rule_store_fails_closed_too(self):
        with blocked("py7zr"):
            with self.assertRaises(native.Missing):
                yara_rules.scan(put("x.txt", b"hello"))
            with self.assertRaises(native.Missing):
                vault.read(config.YARA_FORGE)

    def test_a_check_in_blotters_own_process_fails_closed(self):
        def scan(path):
            raise native.Missing("vt", ImportError(WINDOWS.format("_quoting_c")))
        check = fake_check("virustotal")
        check.scan = scan
        job = wait_done(Runner(mock.MagicMock(), [check, fake_check("clamav")]).start(copy_file(), "x", 4, "s" * 64))
        [f] = job.checks["virustotal"]["findings"]
        self.assertIn(UNCHECKED, f.signals)
        self.assertTrue(f.text.startswith("Windows blocked part of Blotter"))
        self.assertEqual(job.verdict["verdict"], "couldnt_fully_check")

    def test_the_same_reason_from_two_checks_shows_once(self):
        text = str(native.Missing("py7zr", ImportError(WINDOWS.format("_bcj"))))
        found = [Finding("archive", ERROR, text, {}, [UNCHECKED]), Finding("yara", ERROR, text, {}, [UNCHECKED]),
                 ENGINE_RAN]
        self.assertEqual(decide(found)["reasons"].count(text), 1)


class DeepCheckTests(unittest.TestCase):
    def test_capa_blocked_by_windows_is_named(self):
        from blotter.analyze import filetype
        from blotter.checks import capabilities
        err = ("Traceback (most recent call last):\n  ...\nImportError: " + WINDOWS.format("flirt")).encode()
        path = put("a.exe", b"MZ" + bytes(100))
        with mock.patch.object(capabilities.filetype, "detect", return_value=filetype.FileType("program", "p", "pe", {})), \
                mock.patch.object(capabilities, "_without_overlay", return_value=(str(path), None)), \
                mock.patch.object(capabilities.config, "CAPA_RULES", Path(tempfile.mkdtemp())), \
                mock.patch.object(capabilities.procs, "run", return_value=(1, b"", err)):
            [f] = capabilities.scan(path)
        self.assertEqual(f.level, ERROR)
        self.assertTrue(f.text.startswith("Windows blocked part of Blotter: the deep check (capa) (flirt)"), f.text)
        self.assertTrue(f.details["blocked_by_windows"])
        self.assertEqual(decide([f, ENGINE_RAN])["verdict"], "couldnt_fully_check")


class SignatureTests(unittest.TestCase):
    def test_no_signature_passes_unchecked(self):
        with blocked("cryptography", file="_rust"):
            with self.assertRaises(signing.BadSignature) as caught:
                signing.verify(signing.CODE_KEY, signing.RELEASE, b"data", "c2ln")
        self.assertIn("can't check signatures", str(caught.exception))
        self.assertIn("Windows blocked part of Blotter", str(caught.exception))

    def test_update_bat_refuses(self):
        release = {"tag_name": "v9.9.9", "assets": [{"name": "blotter-9.9.9.json", "browser_download_url": "m"},
                                                    {"name": "blotter-9.9.9.json.sig", "browser_download_url": "s"}]}
        with blocked("cryptography", file="_rust"), mock.patch.object(selfupdate, "_fetch", return_value=b"{}"):
            with self.assertRaises(selfupdate.Refused) as caught:
                selfupdate.check(release, (0, 9, 0))
        self.assertIn("can't check signatures", str(caught.exception))

    def test_the_intel_pack_is_refused(self):
        with blocked("cryptography", file="_rust"):
            with self.assertRaises(signing.BadSignature):
                intel.apply(b'{"kind": "blotter-intel"}', "c2ln")

    def test_the_check_code_needs_no_native_part(self):
        with blocked("cryptography", file="_rust"):
            self.assertRegex(signing.check_code(), r"^\w{4}-\w{4}-\w{4}$")


def python_with_blocks(code: str, *names, file="_x") -> subprocess.CompletedProcess:
    """Run code in a fresh Python where these packages fail to import like a Windows block."""
    boot = (f"import sys, importlib.abc\n"
            f"class B(importlib.abc.MetaPathFinder):\n"
            f"    def find_spec(self, name, path=None, target=None):\n"
            f"        if any(name == n or name.startswith(n + '.') for n in {set(names)!r}):\n"
            f"            raise ImportError({WINDOWS.format(file)!r}, name=name)\n"
            f"sys.meta_path.insert(0, B())\nsys.path.insert(0, {str(ROOT)!r})\n")
    env = {**os.environ, "BLOTTER_HOME": tempfile.mkdtemp(), "BLOTTER_PORT": "48999"}
    return subprocess.run([sys.executable, "-I", "-c", boot + code], capture_output=True, text=True, env=env,
                          timeout=120)


class StartupTests(unittest.TestCase):
    def test_blotters_page_blocked_gives_a_plain_message(self):
        run = python_with_blocks("import blotter.__main__ as m; sys.argv = ['blotter', '--no-browser']; "
                                 "sys.exit(m.main())", "pydantic_core", "fastapi", file="_pydantic_core")
        self.assertEqual(run.returncode, 1, run.stderr)
        self.assertIn("Blotter can't start: Windows blocked part of it (_pydantic_core)", run.stdout)
        self.assertNotIn("Traceback", run.stdout + run.stderr)

    def test_optional_parts_blocked_at_start_change_nothing(self):
        # requests and urllib3 try these and carry on without them
        run = python_with_blocks("import blotter.app, blotter.network, requests; "
                                 "from blotter.checks import load_checks; load_checks(); print('started')",
                                 "_brotli", "brotli", "backports", "charset_normalizer", "chardet")
        self.assertIn("started", run.stdout, run.stderr)

    def test_checks_load_with_every_check_part_blocked(self):
        run = python_with_blocks("from blotter.checks import load_checks; "
                                 "print(sorted(type(m).__name__ for m in load_checks()))",
                                 "py7zr", "yara", "cryptography", "msoffcrypto", "capa", "vt", "aiohttp")
        self.assertIn("'module'", run.stdout, run.stderr)
        self.assertNotIn("SimpleNamespace", run.stdout, "no check is replaced by a broken stand-in")

    def test_startup_needs_no_unsigned_part_but_blotters_page(self):
        code = ("import os, blotter.app\nfrom blotter.checks import load_checks\nload_checks()\n"
                "site = [m.__file__ for m in list(sys.modules.values())\n"
                "        if str(getattr(m, '__file__', '')).endswith('.pyd') and 'site-packages' in m.__file__]\n"
                "print(sorted(os.path.basename(f).split('.')[0] for f in site))")
        run = python_with_blocks(code)
        loaded = set(eval(run.stdout.strip().splitlines()[-1]))
        # pydantic_core: FastAPI needs it. The others are optional for requests/urllib3 (see the test above).
        self.assertLessEqual(loaded, {"_pydantic_core", "_brotli", "_zstd", "cd", "md"}, run.stderr)

    def test_aiohttp_runs_as_pure_python(self):
        code = ("import os, blotter, aiohttp, aiohttp.http_websocket, vt\n"
                "print(os.environ['AIOHTTP_NO_EXTENSIONS'])\n"
                "print(sorted(m.__name__ for m in list(sys.modules.values())\n"
                "             if str(getattr(m, '__file__', '')).endswith('.pyd') and 'site-packages' in m.__file__))")
        run = python_with_blocks(code)
        lines = run.stdout.splitlines()
        self.assertEqual(lines[0], "1", run.stderr)
        loaded = set(eval(lines[1]))
        self.assertNotIn("aiohttp._websocket.mask", loaded)
        self.assertFalse({"multidict._multidict", "yarl._quoting_c", "frozenlist._frozenlist",
                          "propcache._helpers_c", "aiohttp._http_parser", "aiohttp._websocket.reader_c"} & loaded)
        # aiohttp tries _http_writer whatever the setting, but carries on without it:
        run = python_with_blocks("import blotter, aiohttp, aiohttp.http_websocket, vt; print('ok')",
                                 "aiohttp._http_writer", "aiohttp._websocket.mask")
        self.assertIn("ok", run.stdout, run.stderr)


class SettingsTests(unittest.TestCase):
    def test_settings_shows_blocked_parts(self):
        app = make_app()
        client = client_for(app)
        answer = json.dumps([{"part": "py7zr", "blocked_by_windows": True, "file": "_bcj", "what": "the 7z reader"}])
        with mock.patch("blotter.procs.run", return_value=(0, answer.encode(), b"")) as run:
            client.get("/api/status")
            for _ in range(200):
                parts = client.get("/api/status").json()["parts"]
                if parts["checked"]:
                    break
                import time
                time.sleep(0.02)
        self.assertEqual(parts["blocked"][0]["file"], "_bcj")
        self.assertEqual(run.call_count, 1, "at most every 10 minutes")
        js = (ROOT / "blotter" / "static" / "app.js").read_text(encoding="utf-8")
        self.assertIn('$("parts-state").textContent = partsText(s.parts)', js)
        self.assertIn('id="parts-state"', (ROOT / "blotter" / "static" / "index.html").read_text(encoding="utf-8"))

    def test_setup_stops_only_for_blotter_itself_and_warns_for_the_rest(self):
        setup = (ROOT / "setup.bat").read_text(encoding="utf-8")
        self.assertIn('"%PY%" -c "import blotter.app, blotter.checks" >nul 2>&1', setup)
        self.assertIn('"%PY%" -c "import blotter.native as n; n.warn()"', setup)
        out = io.StringIO()
        with blocked("yara", file="yara"), contextlib.redirect_stdout(out):
            native.warn()
        self.assertIn("the YARA engine (yara): blocked by Windows", out.getvalue())
        self.assertIn("Couldn't fully check", out.getvalue())

    def test_the_probe_runs_in_a_fresh_python(self):
        run = subprocess.run([sys.executable, "-I", "-c", f"import sys; sys.path.insert(0, {str(ROOT)!r}); "
                              + native.PROBE_CODE], capture_output=True, text=True, timeout=180)
        self.assertEqual(json.loads(run.stdout), [], run.stderr)


if __name__ == "__main__":
    unittest.main()
