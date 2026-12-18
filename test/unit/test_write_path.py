"""Tests for the audit write path: entry formatting, the ring buffer between
the main thread and the writer thread, and how the writer drains it.

Each test starts its own server so configs that only apply at startup can be
exercised. Set VALKEY_SERVER and AUDIT_MODULE_PATH to choose the binaries.
"""
import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest

import redis

ENTRY_MAX_CHARS = 4093  # longest entry without its trailing newline


def _free_port():
    s = socket.socket()
    s.bind(("", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _read(path):
    try:
        with open(path) as f:
            return f.read()
    except FileNotFoundError:
        return ""


class WritePathTestBase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.valkey_server = os.environ.get("VALKEY_SERVER", "valkey-server")
        cls.module_path = os.environ.get(
            "AUDIT_MODULE_PATH",
            os.path.join(os.path.dirname(__file__), "..", "..", "libvalkeyaudit.so"),
        )
        if not os.path.exists(cls.module_path):
            raise FileNotFoundError(f"Audit module not found at {cls.module_path}")

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix="vka-wpath-")
        self.port = _free_port()
        self.audit_log = os.path.join(self.temp_dir, "audit.log")
        self.server_log = os.path.join(self.temp_dir, "server.log")
        self.proc = None
        self.client = None
        self.env = dict(os.environ)

    def tearDown(self):
        if self.client:
            try:
                self.client.close()
            except Exception:
                pass
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    # ---- helpers -----------------------------------------------------------

    def _config(self, protocol=None, fmt="text", extra=()):
        conf = os.path.join(self.temp_dir, "valkey.conf")
        with open(conf, "w") as f:
            f.write(f"port {self.port}\n")
            f.write("bind 127.0.0.1\n")
            f.write('save ""\n')
            f.write(f"logfile {self.server_log}\n")
            f.write(f"dir {self.temp_dir}\n")
            f.write(f"loadmodule {self.module_path}\n")
            f.write(f"audit.protocol {protocol or 'file ' + self.audit_log}\n")
            f.write(f"audit.format {fmt}\n")
            f.write("audit.events all\n")
            f.write("audit.command_result_mode all\n")
            for line in extra:
                f.write(f"{line}\n")
        return conf

    def _start(self, conf):
        self.proc = subprocess.Popen([self.valkey_server, conf], env=self.env,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 10
        while time.time() < deadline:
            if self.proc.poll() is not None:
                self.fail(f"valkey-server exited early:\n{_read(self.server_log)}")
            try:
                c = redis.Redis(host="127.0.0.1", port=self.port, decode_responses=True)
                c.ping()
                self.client = c
                return c
            except redis.exceptions.ConnectionError:
                time.sleep(0.05)
        self.fail("valkey-server did not start within 10s")

    def _stop(self):
        """Shut down cleanly so the writer thread flushes everything."""
        try:
            self.client.shutdown(nosave=True)
        except redis.exceptions.ConnectionError:
            pass
        self.proc.wait(timeout=10)

    def _lines(self, path=None):
        return _read(path or self.audit_log).splitlines(keepends=True)

    def _wait_for(self, predicate, timeout=5.0, interval=0.01):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if predicate():
                return True
            time.sleep(interval)
        return predicate()

    def _commands_audited(self):
        self.client.set("__probe__", "1")
        if not self._wait_for(lambda: " set result=" in _read(self.audit_log)
                              or '"command":"set"' in _read(self.audit_log)
                              or ",set," in _read(self.audit_log), timeout=1.5):
            self.skipTest("server has no command result events (needs Valkey 9.1+)")


class EntryFormattingTests(WritePathTestBase):
    """Item 1: entries reach the ring without a second format pass, unchanged."""

    def _check_format(self, fmt):
        self._start(self._config(fmt=fmt))
        self._commands_audited()
        for i in range(50):
            self.client.set(f"k{i}", f"v{i}")
            self.client.get(f"k{i}")
        self._stop()
        lines = self._lines()
        self.assertGreaterEqual(len(lines), 100)
        for line in lines:
            self.assertTrue(line.endswith("\n"), repr(line))
            self.assertNotIn("\n", line[:-1])
            if fmt == "json":
                json.loads(line)
            elif fmt == "text":
                self.assertRegex(line, r"^\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\] \[\w+\] ")

    def test_text_entries_are_complete_lines(self):
        self._check_format("text")

    def test_json_entries_are_complete_lines(self):
        self._check_format("json")

    def test_csv_entries_are_complete_lines(self):
        self._check_format("csv")

    def test_overlong_entry_is_truncated_to_4093_chars(self):
        """The cap the former second vsnprintf pass applied is kept exactly."""
        client = self._start(self._config(extra=["audit.payload_maxsize 1500"]))
        self._commands_audited()
        user = "u" * 3000                      # usernames are not length-limited
        client.execute_command("ACL", "SETUSER", user, "on", ">pw", "~*", "+@all")
        c = redis.Redis(host="127.0.0.1", port=self.port, username=user, password="pw")
        c.set("long", "x" * 1500)
        c.close()
        self._stop()
        long_lines = [l for l in self._lines() if user in l and " set result=" in l]
        self.assertEqual(len(long_lines), 1, self._lines()[-5:])
        self.assertEqual(len(long_lines[0]), ENTRY_MAX_CHARS + 1)   # + newline
        self.assertTrue(long_lines[0].endswith("\n"))


if __name__ == "__main__":
    unittest.main()
