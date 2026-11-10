"""Ease-of-use round: a release brings its own Python, ClamAV is opt-in, the new answer names, progress on big archives."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from blotter import clamav, config, sandbox, settings, updates, worker
from blotter.cache import Cache
from blotter.checks import archive
from blotter.findings import CLEAR, Finding
from blotter.runner import Runner
from blotter.verdict import VERDICTS
from tests.test_review_fixes import ROOT, put, wait_done
from tests import test_runner_app

sys.path.insert(0, str(ROOT / "tools"))
import make_release  # noqa: E402

STATIC = ROOT / "blotter" / "static"


def bat(name) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


class BundledPythonTests(unittest.TestCase):
    def test_a_git_copy_isnt_bundled(self):
        self.assertFalse(sandbox.bundled())

    def test_a_release_runs_workers_on_its_own_python_by_absolute_path(self):
        home = Path(tempfile.mkdtemp())
        exe = home / "python" / "python.exe"
        exe.parent.mkdir()
        exe.write_bytes(b"")
        with mock.patch.object(config, "BUNDLED_PYTHON", exe), mock.patch.object(sys, "prefix", str(exe.parent)):
            self.assertTrue(sandbox.bundled())
            for mode in ("appcontainer", "low-integrity"):
                with mock.patch.dict(sandbox._state, mode=mode):
                    self.assertEqual(sandbox.python(), str(exe))
                    self.assertTrue(Path(sandbox.python()).is_absolute())

    def test_a_release_needs_no_private_runtime_copy(self):
        with mock.patch.object(sandbox, "bundled", return_value=True), \
                mock.patch.object(sandbox, "_copy_runtime", side_effect=AssertionError("copied")), \
                mock.patch.object(sandbox, "_container_sid", return_value=(None, "S-1-15-2-1")), \
                mock.patch.object(sandbox, "_works", return_value=True), \
                mock.patch.object(sandbox, "_ensure_grant") as grant, \
                mock.patch.dict(sandbox._state, mode=None, sid=None, why=""):
            self.assertEqual(sandbox.prepare()["mode"], "appcontainer")
        self.assertEqual([c.args[0] for c in grant.call_args_list], [config.ROOT, config.HOME / "rules"])

    def test_nothing_in_a_release_uses_what_the_embeddable_python_lacks(self):
        for path in (ROOT / "blotter").rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            for module in ("import tkinter", "import pip", "import venv", "import ensurepip", "import idlelib"):
                self.assertNotIn(module, text, path)

    def test_no_batch_file_uses_pip_or_installs_python(self):
        for name in ("setup.bat", "update.bat", "Start Blotter.bat"):
            text = bat(name)
            for word in ("pip ", "winget", "py -3", "requirements.txt"):
                self.assertNotIn(word, text, name)
            self.assertIn(r'"PY=python\python.exe"', text, name)


class PickTests(unittest.TestCase):
    def test_the_dialog_keeps_a_shortcut_a_shortcut_and_is_stdlib_only(self):
        from blotter import pick
        self.assertTrue(pick._FLAGS & 0x00100000, "OFN_NODEREFERENCELINKS: Blotter checks the .lnk itself")
        done = subprocess.run([sys.executable, "-I", "-S", "-c",
                               f"import runpy; runpy.run_path({str(ROOT / 'blotter' / 'pick.py')!r}); print('loaded')"],
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(done.stdout.strip(), "loaded", done.stderr)

    def test_the_dialogs_settings_can_be_made(self):
        import ctypes

        from blotter import pick
        path = ctypes.create_unicode_buffer(pick._ROOM)
        box = pick._box(None, path)
        self.assertEqual(box.lStructSize, 152, "the size 64-bit Windows expects")
        box.lpstrFile  # reading it back works: it points at the buffer
        ctypes.memmove(path, "C:\\x".encode("utf-16-le") + b"\0\0", 10)
        self.assertEqual(box.lpstrFile, "C:\\x")


class ClamAVOptInTests(unittest.TestCase):
    def test_off_unless_switched_on(self):
        self.assertFalse(settings.DEFAULTS["clamav"])

    def test_someone_who_switched_it_on_keeps_it(self):
        config.SETTINGS_PATH.parent.mkdir(parents=True, exist_ok=True)
        before = config.SETTINGS_PATH.read_bytes() if config.SETTINGS_PATH.is_file() else None
        try:
            config.SETTINGS_PATH.write_text(json.dumps({"clamav": True}), encoding="utf-8")
            self.assertTrue(settings.load()["clamav"])
        finally:
            config.SETTINGS_PATH.unlink()
            if before is not None:
                config.SETTINGS_PATH.write_bytes(before)

    def test_setup_doesnt_ask_about_it(self):
        self.assertNotIn("ClamAV", bat("setup.bat"))
        self.assertNotIn("--clamav", bat("setup.bat"))

    def test_the_page_says_where_to_switch_it_on(self):
        page = (STATIC / "index.html").read_text(encoding="utf-8")
        self.assertIn("Switch on <b>ClamAV</b> under Settings", page)
        self.assertNotIn("answer <b>Y</b>", page)


class ClamAVFromSettingsTests(unittest.TestCase):
    """Switching it on the first time sets it up, on the real web server."""
    setUpClass = test_runner_app.AppTests.setUpClass
    tearDownClass = test_runner_app.AppTests.tearDownClass
    request = test_runner_app.AppTests.request
    post = test_runner_app.AppTests.post

    def tearDown(self):
        settings.update({"clamav": False})

    def wait(self):
        for _ in range(200):
            status = self.request("/api/status")[1]["clamav"]
            if not status["setting_up"]:
                return status
            time.sleep(0.02)
        self.fail("still setting up")

    def switch_on(self, freshclam):
        calls = []
        with mock.patch.object(clamav, "installed", return_value=False), \
                mock.patch.object(updates, "clamav", side_effect=lambda: calls.append("program")), \
                mock.patch.object(clamav, "freshclam", side_effect=freshclam), \
                mock.patch.object(clamav.service, "start", side_effect=lambda: calls.append("start")):
            self.post("/api/settings", {"clamav": True})
            return self.wait(), calls

    def test_it_downloads_then_starts(self):
        status, calls = self.switch_on(lambda: "fine")
        self.assertEqual(calls, ["program", "start"])
        self.assertEqual(status["setup_error"], "")
        self.assertTrue(settings.load()["clamav"])

    def test_a_failed_download_goes_back_to_off_and_says_why(self):
        def fail():
            raise RuntimeError("no internet")
        status, calls = self.switch_on(fail)
        self.assertEqual(calls, ["program"])
        self.assertIn("no internet", status["setup_error"])
        self.assertFalse(settings.load()["clamav"])


class AnswerNameTests(unittest.TestCase):
    def test_the_two_new_names(self):
        self.assertEqual(VERDICTS["suspicious"][0], "Caution: signs of hiding")
        self.assertEqual(VERDICTS["unusual"][0], "Caution: risky abilities (common for mods)")

    def test_the_old_names_are_gone_from_what_people_read(self):
        for path in [ROOT / "README.txt", ROOT / "CHANGES.txt", STATIC / "index.html", STATIC / "app.js"]:
            text = path.read_text(encoding="utf-8")
            for old in ("Suspicious", "Unusual"):
                self.assertNotIn(old, text, path)


class ReadmeTests(unittest.TestCase):
    def setUp(self):
        self.readme = bat("README.txt")

    def test_no_unblock_advice_only_stop_and_send_a_screenshot(self):
        for line in self.readme.splitlines():
            if "nblock" in line:
                self.assertRegex(line, r"[Dd]on't|never|not ", line)
        self.assertIn("send a screenshot", self.readme)

    def test_no_python_install_or_pip_for_the_person_installing(self):
        start = self.readme[:self.readme.index("FOR DEVELOPERS")]
        for word in ("winget", "pip ", "--require-hashes", ".venv"):
            self.assertNotIn(word, start)


class ProgressTests(unittest.TestCase):
    def folder(self) -> Path:
        return Path(tempfile.mkdtemp())

    def test_reads_only_two_small_numbers(self):
        work = self.folder()
        self.assertIsNone(worker.read_progress(work))
        for bad in (b"not json", b"[1, 2]", b'{"files": 1}', b'{"files": "1", "bytes": 2}', b'{"files": true, "bytes": 2}',
                    b'{"files": -1, "bytes": 2}', b'{"files": 1, "bytes": 1e3}', b'{"files": 10000000, "bytes": 2}',
                    b'{"files": 1, "bytes": 2, "x": "' + b"y" * 500 + b'"}'):
            (work / config.PROGRESS_FILE).write_bytes(bad)
            self.assertIsNone(worker.read_progress(work), bad)
        (work / config.PROGRESS_FILE).write_bytes(b'{"files": 7, "bytes": 2048, "name": "evil"}')
        self.assertEqual(worker.read_progress(work), {"files": 7, "bytes": 2048})

    def test_the_sweep_reports_at_most_once_a_second(self):
        work = self.folder()
        sweep = archive.Sweep()
        with mock.patch.dict(os.environ, BLOTTER_WORK=str(work)):
            sweep.checked = 1
            sweep.report()
            self.assertEqual(worker.read_progress(work)["files"], 1)
            sweep.checked = 2
            sweep.report()
            self.assertEqual(worker.read_progress(work)["files"], 1)
            sweep.reported = 0.0
            sweep.report()
            self.assertEqual(worker.read_progress(work)["files"], 2)
        self.assertEqual([p.name for p in work.iterdir()], [config.PROGRESS_FILE])

    def test_outside_a_worker_it_writes_nothing(self):
        with mock.patch.dict(os.environ):
            os.environ.pop("BLOTTER_WORK", None)
            archive.Sweep().report()

    def test_the_watcher_passes_it_on_and_stops(self):
        work = self.folder()
        (work / config.PROGRESS_FILE).write_bytes(b'{"files": 3, "bytes": 9}')
        seen, stop = [], threading.Event()
        thread = threading.Thread(target=worker._watch_progress, args=(work, seen.append, stop), daemon=True)
        thread.start()
        for _ in range(100):
            if seen:
                break
            time.sleep(0.05)
        stop.set()
        thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(seen[0], {"files": 3, "bytes": 9})

    def test_a_card_shows_it_while_the_check_runs(self):
        release, told = threading.Event(), threading.Event()

        def fake_run(*args, progress=None, **kwargs):
            progress({"files": 240, "bytes": 5000})
            told.set()
            release.wait(10)
            return [Finding("archive", CLEAR, "Fine.")]

        check = types.SimpleNamespace(ID="archive", NAME="Archive contents", ORDER=1, TIMEOUT=20, CACHE=False,
                                      NEEDS_FILE=True, PROGRESS=True, __name__=worker.PREFIX + "archive", scan=None)
        runner = Runner(Cache(Path(tempfile.mkdtemp()) / "c.sqlite3"), [check])
        with mock.patch.object(worker, "run", fake_run):
            job = runner.start(put("a.zip", b"x"), "a.zip", 1, "1" * 64)
            self.assertTrue(told.wait(10))
            self.assertEqual(job.to_dict()["checks"][0]["progress"], {"files": 240, "bytes": 5000})
            release.set()
            wait_done(job)
        self.assertEqual(job.state, "done")

    def test_the_page_words_it(self):
        script = (STATIC / "app.js").read_text(encoding="utf-8")
        self.assertIn("checked so far", script)
        self.assertIn("workingOn(c)", script)

    def test_a_real_archive_says_how_far_it_got(self):
        """The real check in a real worker: a run long enough for the card to be told."""
        seen = []
        data = Path(tempfile.mkdtemp()) / "big.zip"
        with zipfile.ZipFile(data, "w", zipfile.ZIP_STORED) as z:
            for n in range(600):
                z.writestr(f"file{n}.txt", os.urandom(50_000).hex())
        found = worker.run("blotter.checks.archive", data, "big.zip", "0" * 64, timeout=180, progress=seen.append)
        self.assertTrue(found)
        if seen:  # a very fast PC can finish before the first look, one second in
            self.assertGreater(seen[-1]["files"], 0)
            self.assertEqual(seen, sorted(seen, key=lambda s: s["files"]))


class ReleaseBundleTests(unittest.TestCase):
    def test_pth_lists_only_the_library_the_app_and_its_packages(self):
        self.assertEqual(make_release.PTH.split(), ["python313.zip", ".", "..", r"Lib\site-packages"])
        self.assertNotIn("import site", make_release.PTH)

    def test_the_pin_must_name_python_org_and_a_checksum(self):
        sha = "a" * 64
        self.assertEqual(make_release.embed_pin(f"# x\nurl = https://www.python.org/p.zip\nsha256 = {sha}\n"),
                         ("https://www.python.org/p.zip", sha))
        for bad in (f"url = https://example.invalid/p.zip\nsha256 = {sha}\n", "url = https://www.python.org/p.zip\n",
                    "url = https://www.python.org/p.zip\nsha256 = abc\n"):
            with self.assertRaises(make_release.ReleaseError):
                make_release.embed_pin(bad)

    def test_the_real_pin_is_good(self):
        url, _ = make_release.embed_pin(bat("tools/python-embed.txt"))
        self.assertIn(f"-{make_release.PYTHON[0]}.{make_release.PYTHON[1]}.", url)
        self.assertIn("embed-amd64.zip", url)

    def test_other_bytes_than_the_pin_are_refused(self):
        cache = Path(tempfile.mkdtemp())
        (cache / "p.zip").write_bytes(b"swapped")
        with self.assertRaises(make_release.ReleaseError):
            make_release.embed_zip("https://www.python.org/p.zip", hashlib.sha256(b"real").hexdigest(), cache)
        self.assertEqual(make_release.embed_zip("https://www.python.org/p.zip", hashlib.sha256(b"swapped").hexdigest(),
                                                cache), b"swapped")

    def test_the_bundle_goes_in_the_zip(self):
        from tests.test_release_safety import ReleaseBuildTests
        repo = ReleaseBuildTests().repo({"requirements.txt": "x\n"})
        out = Path(tempfile.mkdtemp())
        seen = {}

        def extra(files):
            seen.update(files)
            return {"python/python.exe": b"exe"}

        make_release.build(repo, out, extra)
        self.assertIn("requirements.txt", seen)
        with zipfile.ZipFile(out / "blotter-0.3.0.zip") as z:
            self.assertEqual(z.read("blotter-0.3.0/python/python.exe"), b"exe")

    def test_deleted_launchers_leave_no_checksums_behind(self):
        packages = Path(tempfile.mkdtemp())
        record = packages / "tool-1.0.dist-info" / "RECORD"
        record.parent.mkdir()
        record.write_bytes(b"../../bin/tool.exe,sha256=differs-per-build,108396\r\ntool/__init__.py,sha256=same,12\r\n")
        make_release._forget_launchers(packages)
        self.assertEqual(record.read_bytes(), b"tool/__init__.py,sha256=same,12\r\n")

    def test_every_part_is_listed_with_its_licence(self):
        packages = Path(tempfile.mkdtemp())

        def part(name, *lines):
            info = packages / f"{name}-1.0.dist-info"
            info.mkdir()
            (info / "METADATA").write_text("\n".join([f"Name: {name}", "Version: 1.0", *lines]) + "\n\nbody\n")

        part("declared", "License-Expression: MIT")
        part("old-style", "License: UNKNOWN", "Classifier: License :: OSI Approved :: Apache Software License")
        listed = make_release.third_party(packages).decode("utf-8")
        self.assertIn("declared 1.0, MIT, https://pypi.org/project/declared/1.0/", listed)
        self.assertIn("old-style 1.0, Apache Software License,", listed)
        part("silent")
        with self.assertRaises(make_release.ReleaseError):
            make_release.third_party(packages)

    def test_no_part_without_a_licence_is_pinned(self):
        pins = bat("requirements.txt").lower()
        for name in ("ida-settings==", "ida-hcli=="):
            self.assertNotIn(name, pins)

    def test_too_long_a_path_is_refused(self):
        from tests.test_release_safety import ReleaseBuildTests
        repo = ReleaseBuildTests().repo()
        with self.assertRaises(make_release.ReleaseError):
            make_release.build(repo, Path(tempfile.mkdtemp()), lambda files: {"python/" + "x" * 300: b""})

    def test_the_build_tool_and_pin_stay_out_of_the_zip(self):
        self.assertIn("tools/python-embed.txt", make_release.LEFT_OUT)


@unittest.skipUnless(sys.platform == "win32", "Windows batch files")
class UpdateBatSwapTests(unittest.TestCase):
    """The real update.bat. A harmless Windows program stands in for python.exe, so selfupdate doesn't run."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        shutil.copy(ROOT / "update.bat", self.root / "update.bat")
        self.stand_in = Path(os.environ["SystemRoot"]) / "System32" / "hostname.exe"
        (self.root / "python").mkdir()
        shutil.copy(self.stand_in, self.root / "python" / "python.exe")
        (self.root / "python" / "old.txt").write_text("old")

    def waiting(self, ready=True):
        new = self.root / ".update-new"
        (new / "python").mkdir(parents=True)
        shutil.copy(self.stand_in, new / "python" / "python.exe")
        (new / "python" / "new.txt").write_text("new")
        if ready:
            (new / "python-ready").write_text("0.3.0")

    def run_it(self) -> str:
        return subprocess.run(["cmd", "/c", str(self.root / "update.bat")], stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, timeout=60, cwd=self.root).stdout

    def test_it_swaps_the_waiting_python_in(self):
        self.waiting()
        out = self.run_it()
        self.assertIn("The update is finished", out)
        self.assertTrue((self.root / "python" / "new.txt").is_file())
        self.assertFalse((self.root / "python" / "old.txt").exists())
        self.assertTrue((self.root / ".update-old" / "python" / "old.txt").is_file())
        self.assertFalse((self.root / ".update-new").exists())

    def test_nothing_waiting_means_nothing_moves(self):
        out = self.run_it()
        self.assertNotIn("update is", out)
        self.assertTrue((self.root / "python" / "old.txt").is_file())

    def test_stopped_between_the_two_moves_it_finishes(self):
        self.waiting()
        shutil.move(self.root / "python", self.root / "gone")
        out = self.run_it()
        self.assertTrue((self.root / "python" / "new.txt").is_file())
        self.assertFalse((self.root / ".update-new").exists())
        self.assertNotIn("Unpack the release zip again", out)

    def test_a_marker_with_nothing_to_move_in_leaves_python_alone(self):
        self.waiting()
        shutil.rmtree(self.root / ".update-new" / "python")
        self.run_it()
        self.assertTrue((self.root / "python" / "old.txt").is_file())
        self.assertFalse((self.root / ".update-new").exists())

    def test_a_half_unpacked_python_isnt_touched(self):
        self.waiting(ready=False)
        self.run_it()
        self.assertTrue((self.root / "python" / "old.txt").is_file())

    def test_a_python_in_use_keeps_everything_and_a_later_run_finishes(self):
        self.waiting()
        script = "import sys, time; print('up', flush=True); sys.stdin.read()"
        holder = subprocess.Popen([sys.executable, "-I", "-c", script], cwd=self.root / "python", stdout=subprocess.PIPE,
                                  stdin=subprocess.PIPE)  # a window open in that folder blocks the move
        try:
            holder.stdout.readline()
            out = self.run_it()
        finally:
            holder.communicate(b"")
        self.assertIn("isn't finished", out)
        self.assertTrue((self.root / "python" / "old.txt").is_file())
        self.assertTrue((self.root / ".update-new" / "python-ready").is_file())
        self.assertIn("The update is finished", self.run_it())
        self.assertTrue((self.root / "python" / "new.txt").is_file())


class StartAndSetupTests(unittest.TestCase):
    def test_start_finishes_an_update_first_and_needs_no_setup(self):
        text = bat("Start Blotter.bat")
        self.assertIn(r'if exist ".update-new\python-ready"', text)
        self.assertNotIn("setup.bat first", text)

    def test_setup_stops_with_a_screenshot_when_something_blocks_python(self):
        text = bat("setup.bat")
        self.assertIn("stopped part of Blotter from loading", text)
        self.assertIn("Don't unblock anything", text)

    def test_every_batch_file_has_windows_line_endings(self):
        for path in ROOT.glob("*.bat"):
            data = path.read_bytes()
            self.assertEqual(data.count(b"\n"), data.count(b"\r\n"), path)


class SmallFixTests(unittest.TestCase):
    def test_a_folder_unpacked_again_gets_its_grant_back(self):
        home = Path(tempfile.mkdtemp())
        grants = home / "grants.txt"
        made, answers = [], [False, True]
        with mock.patch.object(sandbox, "GRANTS", grants), mock.patch.object(sandbox, "bundled", return_value=True), \
                mock.patch.object(sandbox, "_container_sid", return_value=(object(), "S-1")), \
                mock.patch.object(sandbox, "grant", side_effect=lambda path, sid: made.append(path)), \
                mock.patch.object(sandbox, "_works", side_effect=lambda: answers.pop(0)), \
                mock.patch.object(config, "HOME", home), mock.patch.object(config, "ROOT", home / "app"), \
                mock.patch.dict(sandbox._state, mode=None, sid=None, why=""):
            (home / "app").mkdir()
            grants.write_text(f"S-1|{home / 'app'}\nS-1|{home / 'rules'}", encoding="utf-8")  # an old record, no real grant
            self.assertEqual(sandbox.prepare()["mode"], "appcontainer")
        self.assertEqual(made, [home / "app", home / "rules"])

    def test_test_mode_without_an_engine_is_couldnt_fully_check(self):
        job = types.SimpleNamespace(sha256="x", trusted=None, checks={
            "clamav": {"name": "ClamAV", "state": "done", "findings": [Finding("clamav", "skipped", "ClamAV is off.")]},
            "filetype": {"name": "Real file type", "state": "done", "findings": [Finding("filetype", CLEAR, "Fits.")]}})
        for test_mode, answer in ((True, "couldnt_fully_check"), (False, "no_known_detections")):
            Runner(None, [], test_mode=test_mode)._score(job)
            self.assertEqual(job.verdict["verdict"], answer)

    def test_only_one_freshclam_at_a_time(self):
        running, most = [], []

        def fake(command, timeout):
            running.append(1)
            most.append(len(running))
            time.sleep(0.05)
            running.pop()
            return 0, b"", b""

        with mock.patch.object(clamav, "_write_configs", return_value=("a", "b")), \
                mock.patch.object(clamav.procs, "run", fake), mock.patch.object(clamav, "has_signatures", return_value=True):
            threads = [threading.Thread(target=clamav.freshclam) for _ in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertEqual(max(most), 1)

    def test_the_report_names_the_signed_answer_properly(self):
        import false_alarm_test
        self.assertEqual(false_alarm_test.title("deep_check_unfinished"), "Signed, deep check couldn't finish")


class LastReviewTests(unittest.TestCase):
    """The last review before release (2026-11-10)."""

    def update(self, **get):
        import contextlib
        import io
        from blotter import selfupdate
        root = Path(tempfile.mkdtemp())
        out = io.StringIO()
        with mock.patch.object(selfupdate, "_running", return_value=False), \
                mock.patch.object(selfupdate.network, "get", **get), contextlib.redirect_stdout(out):
            code = selfupdate.run(root=root, current="0.2.0", ask=lambda q: self.fail("nothing to ask"))
        self.assertEqual(list(root.iterdir()), [], "nothing was changed")
        return code, out.getvalue()

    def test_update_offline_or_with_a_strange_answer_says_so(self):
        import requests
        not_json = mock.Mock(status_code=200, json=mock.Mock(side_effect=ValueError("no JSON")))
        for get in ({"side_effect": requests.ConnectionError()}, {"return_value": not_json}):
            code, out = self.update(**get)
            self.assertEqual(code, 1)
            self.assertIn("Couldn't reach GitHub", out)
            self.assertNotIn("Traceback", out)

    def test_update_sent_to_an_unlisted_address_says_where_to_get_it(self):
        from blotter import network
        code, out = self.update(side_effect=network.NotAllowed("Blotter may not contact new-storage.example"))
        self.assertEqual(code, 1)
        self.assertIn("releases page", out)

    def test_clamav_says_plainly_it_cant_use_a_user_folder_with_accents(self):
        with mock.patch.object(config, "HOME", Path("C:/Users/Zoë/AppData/Local/Blotter")):
            with self.assertRaisesRegex(RuntimeError, "letters like é"):
                clamav._write_configs()
        clamav.check_home()  # the test folder is plain

    def test_old_signatures_still_work_when_the_refresh_fails(self):
        service = clamav.Service()
        service._want = True
        launched = []

        def launch():
            launched.append(1)
            service._stop.set()

        with mock.patch.object(clamav.settings, "load", return_value={"clamav": True}), \
                mock.patch.object(clamav, "installed", return_value=True), \
                mock.patch.object(clamav, "has_signatures", return_value=True), \
                mock.patch.object(clamav, "signatures_age", return_value=float(10 ** 6)), \
                mock.patch.object(clamav, "freshclam", side_effect=RuntimeError("freshclam failed: offline")), \
                mock.patch.object(service, "_launch", launch), mock.patch.object(service, "_set"):
            service._loop()
        self.assertEqual(launched, [1], "clamd starts with the signatures it has")
        self.assertIn("offline", service.message)

    def test_readme_lets_friends_past_the_blue_window_for_update_bat_too(self):
        text = " ".join((ROOT / "README.txt").read_text(encoding="utf-8").split())
        self.assertIn("setup.bat, Start Blotter.bat or update.bat", text)


if __name__ == "__main__":
    unittest.main()
