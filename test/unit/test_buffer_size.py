"""Tests for the audit.buffer_size config (issue #17).

audit.buffer_size sizes the circular buffer between the main thread and the
audit log writer thread. It is a startup-only (immutable) numeric config that
accepts memory units, with a 64KB minimum and 1GB maximum.
"""
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest

import redis

KB = 1024
MB = 1024 * KB
DEFAULT_BUFFER_SIZE = 16 * MB


def _free_port():
    s = socket.socket()
    s.bind(("", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class AuditBufferSizeTest(unittest.TestCase):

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
        self.temp_dir = tempfile.mkdtemp(prefix="vka-bufsize-")
        self.port = _free_port()
        self.audit_log = os.path.join(self.temp_dir, "audit.log")
        self.server_log = os.path.join(self.temp_dir, "server.log")
        self.server_proc = None
        self.client = None

    def tearDown(self):
        if self.client:
            try:
                self.client.close()
            except Exception:
                pass
        if self.server_proc and self.server_proc.poll() is None:
            self.server_proc.terminate()
            try:
                self.server_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.server_proc.kill()
                self.server_proc.wait()
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    # ---- helpers ---------------------------------------------------------

    def _write_config(self, buffer_size=None, load_module=True, events="connections",
                      extra_lines=()):
        conf = os.path.join(self.temp_dir, "valkey.conf")
        with open(conf, "w") as f:
            f.write(f"port {self.port}\n")
            f.write("bind 127.0.0.1\n")
            f.write('save ""\n')
            f.write(f"logfile {self.server_log}\n")
            f.write(f"dir {self.temp_dir}\n")
            f.write("enable-module-command yes\n")  # for MODULE LOADEX
            if load_module:
                f.write(f"loadmodule {self.module_path}\n")
                f.write(f"audit.protocol file {self.audit_log}\n")
                f.write(f"audit.events {events}\n")
                if buffer_size is not None:
                    f.write(f"audit.buffer_size {buffer_size}\n")
                for line in extra_lines:  # later lines override earlier ones
                    f.write(f"{line}\n")
        return conf

    def _audit_info(self, client):
        return client.info("audit")

    def _churn_connections(self, count):
        """Open and close `count` connections; each one logs CONNECTION events."""
        for _ in range(count):
            c = redis.Redis(host="127.0.0.1", port=self.port)
            c.ping()
            c.close()

    def _start_server(self, conf):
        self.server_proc = subprocess.Popen(
            [self.valkey_server, conf],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.time() + 10
        while time.time() < deadline:
            if self.server_proc.poll() is not None:
                self.fail(f"valkey-server exited early:\n{self._server_log_text()}")
            try:
                client = redis.Redis(host="127.0.0.1", port=self.port, decode_responses=True)
                client.ping()
                self.client = client
                return client
            except redis.exceptions.ConnectionError:
                time.sleep(0.1)
        self.fail("valkey-server did not start within 10s")

    def _expect_startup_failure(self, conf):
        self.server_proc = subprocess.Popen(
            [self.valkey_server, conf],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            rc = self.server_proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.fail("valkey-server started, but startup should have been refused")
        self.assertNotEqual(rc, 0)
        return self._server_log_text()

    def _server_log_text(self):
        try:
            with open(self.server_log) as f:
                return f.read()
        except FileNotFoundError:
            return ""

    def _buffer_size(self, client):
        return int(client.config_get("audit.buffer_size")["audit.buffer_size"])

    def _wait_for_audit_lines(self, needle, count, timeout=5):
        """Wait until the audit log has at least `count` lines containing `needle`."""
        found = 0
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                with open(self.audit_log) as f:
                    found = sum(1 for line in f if needle in line)
            except FileNotFoundError:
                found = 0
            if found >= count:
                break
            time.sleep(0.1)
        return found

    # ---- tests -----------------------------------------------------------

    def test_default_buffer_size(self):
        client = self._start_server(self._write_config())
        self.assertEqual(self._buffer_size(client), DEFAULT_BUFFER_SIZE)

    def test_buffer_size_from_config_file_in_bytes(self):
        client = self._start_server(self._write_config(buffer_size=2 * MB))
        self.assertEqual(self._buffer_size(client), 2 * MB)

    def test_buffer_size_from_config_file_with_units(self):
        client = self._start_server(self._write_config(buffer_size="4mb"))
        self.assertEqual(self._buffer_size(client), 4 * MB)

    def test_buffer_size_is_applied_at_startup(self):
        """The buffer is allocated after configs load, so the configured size is used."""
        self._start_server(self._write_config(buffer_size="128kb"))
        self.assertIn("buffer_size=131072", self._server_log_text())

    def test_buffer_allocation_follows_config(self):
        """used_memory reflects the configured buffer, not the 16MB default.

        The buffer comes from ValkeyModule_Alloc, so it counts toward
        used_memory. Before the fix the buffer was allocated before configs
        loaded, so it was always 16MB whatever audit.buffer_size said.
        """
        client = self._start_server(self._write_config(buffer_size="64kb"))
        used_small = int(client.info("memory")["used_memory"])
        client.close()
        self.client = None
        self.server_proc.terminate()
        self.server_proc.wait(timeout=5)

        self.port = _free_port()
        client = self._start_server(self._write_config(buffer_size="64mb"))
        used_large = int(client.info("memory")["used_memory"])

        delta = used_large - used_small
        self.assertGreater(delta, 60 * MB, f"used_memory delta was {delta} bytes")
        self.assertLess(delta, 70 * MB, f"used_memory delta was {delta} bytes")

    def test_buffer_size_via_module_loadex(self):
        client = self._start_server(self._write_config(load_module=False))
        client.execute_command(
            "MODULE", "LOADEX", self.module_path,
            "CONFIG", "audit.protocol", f"file {self.audit_log}",
            "CONFIG", "audit.buffer_size", "8mb",
        )
        self.assertEqual(self._buffer_size(client), 8 * MB)

    def test_config_set_is_rejected(self):
        client = self._start_server(self._write_config(buffer_size="2mb"))
        with self.assertRaises(redis.exceptions.ResponseError) as ctx:
            client.config_set("audit.buffer_size", "4mb")
        self.assertIn("immutable", str(ctx.exception).lower())
        self.assertEqual(self._buffer_size(client), 2 * MB)

    def test_minimum_buffer_size_is_accepted(self):
        client = self._start_server(self._write_config(buffer_size="64kb"))
        self.assertEqual(self._buffer_size(client), 64 * KB)

    RANGE_ERROR = "argument must be between 65536 and 1073741824 inclusive"

    def test_below_minimum_refuses_startup(self):
        log = self._expect_startup_failure(self._write_config(buffer_size=64 * KB - 1))
        self.assertIn("audit.buffer_size", log)
        self.assertIn(self.RANGE_ERROR, log)

    def test_above_maximum_refuses_startup(self):
        log = self._expect_startup_failure(self._write_config(buffer_size=1024 * MB + 1))
        self.assertIn("audit.buffer_size", log)
        self.assertIn(self.RANGE_ERROR, log)

    def test_invalid_value_refuses_startup(self):
        log = self._expect_startup_failure(self._write_config(buffer_size="lots"))
        self.assertIn("audit.buffer_size", log)
        self.assertIn("argument must be a memory value", log)

    def test_events_are_logged_with_minimum_buffer(self):
        """A 64KB buffer still carries events through to the audit log."""
        client = self._start_server(self._write_config(buffer_size="64kb"))
        before = self._wait_for_audit_lines("CONNECTION", 1)

        connections = 100
        for _ in range(connections):
            c = redis.Redis(host="127.0.0.1", port=self.port)
            c.ping()
            c.close()

        # Each connection produces at least a connect event.
        expected = before + connections
        found = self._wait_for_audit_lines("CONNECTION", expected)
        self.assertGreaterEqual(found, expected)
        self.assertEqual(self._buffer_size(client), 64 * KB)

    def test_zero_refuses_startup(self):
        """There is no unbuffered mode: all output goes through the buffer."""
        log = self._expect_startup_failure(self._write_config(buffer_size=0))
        self.assertIn(self.RANGE_ERROR, log)


    # ---- INFO audit buffer metrics ---------------------------------------

    def test_info_reports_buffer_metrics(self):
        client = self._start_server(self._write_config(buffer_size="2mb"))
        info = self._audit_info(client)
        for field in ("audit_buffer_size", "audit_buffer_used_bytes",
                      "audit_buffer_peak_used_bytes", "audit_buffer_dropped_events",
                      "audit_buffer_dropped_bytes"):
            self.assertIn(field, info)
            self.assertIsInstance(info[field], int, field)
        self.assertEqual(info["audit_buffer_size"], 2 * MB)
        self.assertLessEqual(info["audit_buffer_used_bytes"], 2 * MB)
        self.assertEqual(info["audit_buffer_dropped_events"], 0)
        self.assertEqual(info["audit_buffer_dropped_bytes"], 0)

    def test_peak_usage_rises_with_traffic(self):
        client = self._start_server(self._write_config(buffer_size="1mb"))
        self._churn_connections(50)
        self.assertGreaterEqual(self._wait_for_audit_lines("CONNECTION", 50), 50)

        info = self._audit_info(client)
        self.assertGreater(info["audit_buffer_peak_used_bytes"], 0)
        self.assertLessEqual(info["audit_buffer_peak_used_bytes"], 1 * MB)
        self.assertEqual(info["audit_buffer_dropped_events"], 0)

    def test_drops_are_counted_when_writer_is_stalled(self):
        """A TCP destination that never reads stalls the writer thread.

        The writer blocks in send() for up to tcp_timeout_ms, the 64KB buffer
        fills, and further audit lines are dropped and counted.
        """
        sink = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sink.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)  # keep in-flight data small
        sink.bind(("127.0.0.1", 0))
        sink.listen(1)
        sink_port = sink.getsockname()[1]
        accepted = []

        def accept_and_never_read():
            try:
                conn, _ = sink.accept()
                accepted.append(conn)
            except OSError:
                pass

        acceptor = threading.Thread(target=accept_and_never_read, daemon=True)
        acceptor.start()
        try:
            conf = self._write_config(
                buffer_size="64kb",
                extra_lines=(
                    f"audit.protocol tcp 127.0.0.1:{sink_port}",
                    # Also set host/port explicitly: when configs load, the
                    # tcp_host/tcp_port defaults (127.0.0.1:514) otherwise
                    # override the port given in audit.protocol.
                    "audit.tcp_host 127.0.0.1",
                    f"audit.tcp_port {sink_port}",
                    "audit.tcp_timeout_ms 60000",
                ),
            )
            client = self._start_server(conf)

            # Far more audit data than the 64KB buffer plus socket buffers hold.
            info = self._audit_info(client)
            for _ in range(20):
                self._churn_connections(250)
                info = self._audit_info(client)
                if info["audit_buffer_dropped_events"] > 0:
                    break

            self.assertTrue(accepted, "module never connected to the TCP sink")
            self.assertGreater(info["audit_buffer_dropped_events"], 0)
            self.assertGreater(info["audit_buffer_dropped_bytes"], 0)
            # Drops still count as errors, as before.
            self.assertGreaterEqual(info["audit_total_errors"], info["audit_buffer_dropped_events"])
            # The buffer is (nearly) full: less than one audit line of space left.
            self.assertGreater(info["audit_buffer_used_bytes"], 64 * KB - 4096)
            self.assertGreater(info["audit_buffer_peak_used_bytes"], 64 * KB - 4096)
            self.assertLessEqual(info["audit_buffer_peak_used_bytes"], 64 * KB)

            # Rate-limited warning: logged, but far fewer times than drops.
            warnings = self._server_log_text().count("Audit buffer full: dropped")
            self.assertGreaterEqual(warnings, 1)
            self.assertLess(warnings, info["audit_buffer_dropped_events"])

            # Entries are dropped whole: everything that does reach the sink
            # is complete lines.
            conn = accepted[0]
            conn.settimeout(1.0)
            data = bytearray()
            while True:
                try:
                    chunk = conn.recv(1 << 20)
                except socket.timeout:
                    break
                if not chunk:
                    break
                data += chunk
            lines = data.decode().split("\n")
            self.assertEqual(lines[-1], "", "received data does not end with a newline")
            for line in lines[:-1]:
                self.assertRegex(line, r"^\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\] \[\w+\] \S+ .*server_hostname=")
        finally:
            # Closing the sink makes the blocked send() fail, so the server can stop.
            for conn in accepted:
                conn.close()
            sink.close()

    def test_drop_warning_is_rate_limited(self):
        """Many drops within the interval give one warning."""
        sink = socket.socket()
        sink.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        sink.bind(("127.0.0.1", 0))
        sink.listen(1)
        port = sink.getsockname()[1]
        accepted = []
        threading.Thread(target=lambda: accepted.append(sink.accept()[0]), daemon=True).start()
        try:
            client = self._start_server(self._write_config(buffer_size="64kb", extra_lines=(
                f"audit.protocol tcp 127.0.0.1:{port}", "audit.tcp_host 127.0.0.1",
                f"audit.tcp_port {port}", "audit.tcp_timeout_ms 60000")))
            t0 = time.time()
            for _ in range(20):
                self._churn_connections(250)
                if self._audit_info(client)["audit_buffer_dropped_events"] > 100:
                    break
            elapsed = time.time() - t0
            drops = self._audit_info(client)["audit_buffer_dropped_events"]
            warnings = self._server_log_text().count("Audit buffer full: dropped")
            self.assertGreater(drops, 100)
            self.assertGreaterEqual(warnings, 1)
            self.assertLessEqual(warnings, 1 + int(elapsed // 10))
        finally:
            for conn in accepted:
                conn.close()
            sink.close()


if __name__ == "__main__":
    unittest.main()
