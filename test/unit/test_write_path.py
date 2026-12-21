"""Tests for the audit write path: entry formatting, the ring buffer between
the main thread and the writer thread, and how the writer drains it.

Each test starts its own server so configs that only apply at startup can be
exercised. Set VALKEY_SERVER and AUDIT_MODULE_PATH to choose the binaries.
"""
import json
import re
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


def _has_line(data, marker):
    """True once `marker` and the end of its line have been received."""
    i = data.find(marker)
    return i >= 0 and data.find(b"\n", i) >= 0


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

    def _tcp_sink(self):
        """Listener with a tiny receive buffer; returns (listener, port)."""
        lsock = socket.socket()
        lsock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        lsock.bind(("127.0.0.1", 0))
        lsock.listen(1)
        self.addCleanup(lsock.close)
        return lsock, lsock.getsockname()[1]

    def _tcp_config(self, port, extra=()):
        # audit.tcp_host/tcp_port too: the tcp_port default otherwise overrides
        # the port given in audit.protocol when configs load.
        return self._config(protocol=f"tcp 127.0.0.1:{port}",
                            extra=[f"audit.tcp_host 127.0.0.1", f"audit.tcp_port {port}",
                                   "audit.tcp_timeout_ms 60000", *extra])

    @staticmethod
    def _recv_until(conn, predicate, timeout=30):
        conn.settimeout(0.5)
        data = bytearray()
        deadline = time.time() + timeout
        while time.time() < deadline and not predicate(data):
            try:
                chunk = conn.recv(1 << 20)
            except socket.timeout:
                continue
            if not chunk:
                break
            data += chunk
        return data.decode()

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


class TimestampCacheTests(WritePathTestBase):
    """The formatted timestamp is cached per second; it must still track the clock."""

    # POSIX TZ string: needs no tzdata. Local time is UTC+05:30, so a wrong
    # (UTC) or stale cached value shows up as a mismatch.
    TZ = "AUD-5:30"
    OFFSET = 5 * 3600 + 30 * 60
    TS = re.compile(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)")

    def _local(self, t):
        return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(int(t) + self.OFFSET))

    def _check_tracks_clock(self, fmt):
        self.env["TZ"] = self.TZ
        self._start(self._config(fmt=fmt))
        self._commands_audited()
        bounds = {}
        end = time.time() + 2.6
        i = 0
        while time.time() < end:
            before = time.time()
            self.client.set(f"tsk{i}", "v")
            # time(NULL) in the module reads the kernel's coarse clock, which can
            # trail time.time() by a few ms around a second boundary.
            bounds[f"tsk{i}"] = (self._local(before - 0.02), self._local(time.time() + 0.02))
            i += 1
            time.sleep(0.05)
        self._stop()
        seen = set()
        for line in self._lines():
            m = re.search(r"tsk\d+", line)
            if not m or m.group(0) not in bounds:
                continue
            ts = self.TS.search(line).group(1)
            lo, hi = bounds.pop(m.group(0))
            self.assertTrue(lo <= ts <= hi, f"{ts} not in [{lo}, {hi}]: {line!r}")
            seen.add(ts)
        self.assertEqual(bounds, {}, "some SETs were not audited")
        self.assertGreaterEqual(len(seen), 3, f"timestamp did not advance: {sorted(seen)}")

    def test_text_timestamp_tracks_clock(self):
        self._check_tracks_clock("text")

    def test_json_timestamp_tracks_clock(self):
        self._check_tracks_clock("json")

    def test_csv_timestamp_tracks_clock(self):
        self._check_tracks_clock("csv")


class WriterSignallingTests(WritePathTestBase):
    """The writer is only signalled when it is asleep, not while busy or lingering."""

    def _wakeups(self):
        return self.client.info("audit")["audit_buffer_writer_wakeups"]

    def test_lone_entry_is_written_without_waiting_for_the_backstop(self):
        """An idle writer sleeps on a 1 s timed wait; an entry must wake it."""
        client = self._start(self._config())
        self._commands_audited()
        worst = 0.0
        for i in range(5):
            time.sleep(1.2)                       # writer is idle and asleep
            client.set(f"lone{i}", "v")
            t0 = time.time()
            self.assertTrue(self._wait_for(lambda: f"key=lone{i} " in _read(self.audit_log),
                                           timeout=2, interval=0.002))
            worst = max(worst, time.time() - t0)
        self.assertLess(worst, 0.3, f"slowest delivery {worst:.3f}s")

    def test_one_wakeup_per_entry_when_entries_are_spaced_out(self):
        """With the writer idle between entries, each entry wakes it exactly once."""
        client = self._start(self._config())
        self._commands_audited()
        time.sleep(0.3)
        before = self._wakeups()     # this INFO is audited too: 1 entry
        time.sleep(0.3)
        for i in range(5):
            client.set(f"spaced{i}", "v")
            time.sleep(0.1)
        after = self._wakeups()      # read before this INFO's own entry is queued
        self.assertEqual(after - before, 1 + 5)

    def test_steady_stream_needs_almost_no_wakeups(self):
        """Entries ~2 ms apart arrive while the writer is still lingering
        (1 ms naps for up to 10 ms), so the nap timer picks them up and the
        main thread does not have to signal."""
        client = self._start(self._config())
        self._commands_audited()
        for i in range(20):                  # get the writer into its linger
            client.set(f"warm{i}", "v")
        before = self._wakeups()
        n = 300
        for i in range(n):
            client.set(f"steady{i}", "v")
            time.sleep(0.002)
        after = self._wakeups()
        self.assertLessEqual(after - before, n // 20, f"{after - before} wakeups for {n} entries")
        self._stop()
        written = sum(1 for l in self._lines() if " set result=" in l and " key=steady" in l)
        self.assertEqual(written, n)

    def test_writer_linger_ms_config(self):
        client = self._start(self._config())
        cfg = "audit.writer_linger_ms"
        self.assertEqual(int(client.config_get(cfg)[cfg]), 10)
        for good in ("0", "250", "1000"):
            client.config_set(cfg, good)
            self.assertEqual(client.config_get(cfg)[cfg], good)
        for bad in ("-1", "1001", "soon"):
            with self.subTest(value=bad), self.assertRaises(redis.exceptions.ResponseError):
                client.config_set(cfg, bad)
        self.assertEqual(client.config_get(cfg)[cfg], "1000")

    def test_linger_zero_wakes_the_writer_per_entry(self):
        """writer_linger_ms 0 is the behaviour without lingering: the writer
        sleeps as soon as the ring is empty, so spaced entries each wake it."""
        client = self._start(self._config(extra=["audit.writer_linger_ms 0"]))
        self._commands_audited()
        before = self._wakeups()
        n = 100
        for i in range(n):
            client.set(f"nolinger{i}", "v")
            time.sleep(0.002)
        after = self._wakeups()
        self.assertGreaterEqual(after - before, n * 9 // 10, f"{after - before} wakeups for {n} entries")

    def test_linger_change_applies_at_runtime(self):
        client = self._start(self._config(extra=["audit.writer_linger_ms 0"]))
        self._commands_audited()
        client.config_set("audit.writer_linger_ms", "50")
        for i in range(20):
            client.set(f"warm{i}", "v")
        before = self._wakeups()
        for i in range(100):
            client.set(f"relinger{i}", "v")
            time.sleep(0.002)
        self.assertLessEqual(self._wakeups() - before, 5)

    def test_burst_needs_far_fewer_wakeups_than_entries(self):
        client = self._start(self._config())
        self._commands_audited()
        time.sleep(0.3)
        info = client.info("audit")
        events0, wake0 = info["audit_total_events"], info["audit_buffer_writer_wakeups"]

        n = 20000
        pipe = client.pipeline(transaction=False)
        for i in range(n):
            pipe.set(f"burst{i}", "v")
        pipe.execute()
        time.sleep(0.5)

        info = client.info("audit")
        events = info["audit_total_events"] - events0
        wakeups = info["audit_buffer_writer_wakeups"] - wake0
        self.assertGreaterEqual(events, n)
        self.assertLess(wakeups, events / 2, f"{wakeups} wakeups for {events} entries")

        self._stop()
        written = sum(1 for l in self._lines() if " set result=" in l and "key=burst" in l)
        self.assertEqual(written, n)


class SingleLockTests(WritePathTestBase):
    """Many clients, one producer: the main thread queues every entry exactly once."""

    def _parallel_clients(self, io_threads):
        client = self._start(self._config(extra=[f"io-threads {io_threads}"]))
        self._commands_audited()
        threads, per_thread, errors = 16, 500, []

        def work(t):
            try:
                c = redis.Redis(host="127.0.0.1", port=self.port)
                pipe = c.pipeline(transaction=False)
                for i in range(per_thread):
                    pipe.set(f"t{t}:k{i}", "v" * (i % 64))
                pipe.execute()
                c.close()
            except Exception as e:  # pragma: no cover - reported below
                errors.append(e)

        workers = [threading.Thread(target=work, args=(t,)) for t in range(threads)]
        for w in workers:
            w.start()
        for w in workers:
            w.join()
        self.assertEqual(errors, [])
        self._stop()

        seen = {}
        for line in self._lines():
            self.assertTrue(line.endswith("\n"))
            self.assertRegex(line, r"^\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\] \[\w+\] ")
            if " set result=" in line and " key=t" in line:
                key = line.split(" key=")[1].split()[0]
                seen[key] = seen.get(key, 0) + 1
        self.assertEqual(len(seen), threads * per_thread)
        self.assertEqual(set(seen.values()), {1})

    def test_parallel_clients_every_entry_written_once(self):
        self._parallel_clients(io_threads=1)

    def test_parallel_clients_with_io_threads(self):
        self._parallel_clients(io_threads=4)


class SyslogSplittingTests(WritePathTestBase):
    """Item 4: each syslog message is exactly one audit entry."""

    ENTRY_RE = r"^\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\] \[\w+\] \S+ result=\w+ .*server_hostname=\S+"

    def _build_shim(self):
        src = os.path.join(os.path.dirname(__file__), "helpers", "syslog_capture.c")
        so = os.path.join(self.temp_dir, "syslog_capture.so")
        cc = os.environ.get("CC", "cc")
        try:
            subprocess.run([cc, "-shared", "-fPIC", "-O2", "-o", so, src, "-lpthread", "-ldl"],
                           check=True, capture_output=True)
        except (OSError, subprocess.CalledProcessError) as e:
            self.skipTest(f"cannot build syslog capture shim: {e}")
        return so

    def _syslog_run(self, extra=(), chunk=None, n=3000):
        capture = os.path.join(self.temp_dir, "syslog.txt")
        self.env["LD_PRELOAD"] = self._build_shim()
        self.env["SYSLOG_CAPTURE_FILE"] = capture
        client = self._start(self._config(protocol="syslog local0",
                                          extra=["audit.payload_maxsize 1024", *extra]))
        self.client.set("__probe__", "1")
        if not self._wait_for(lambda: " set result=" in _read(capture), timeout=1.5):
            self.skipTest("server has no command result events (needs Valkey 9.1+)")

        # Entries of many different lengths, pipelined so the writer drains
        # full chunks and entries keep landing across chunk boundaries.
        chunk = chunk or n
        for start in range(0, n, chunk):
            pipe = client.pipeline(transaction=False)
            for i in range(start, min(start + chunk, n)):
                pipe.set(f"sys{i}", "p" * (i * 37 % 900))
            pipe.execute()
        self._stop()

        messages = _read(capture).splitlines()
        bad = [m for m in messages if "\x1f" in m or not re.match(self.ENTRY_RE, m)]
        self.assertEqual(bad[:3], [], f"{len(bad)} of {len(messages)} messages are not one whole entry")
        sets = [m for m in messages if " set result=" in m and " key=sys" in m]
        self.assertEqual(len(sets), n)

    def test_entries_crossing_chunk_boundaries_stay_whole(self):
        self._syslog_run()

    def test_entries_wrapping_around_a_small_ring_stay_whole(self):
        """A 64 KB ring wraps every ~100 entries; wrapped entries are copied whole."""
        self._syslog_run(extra=["audit.buffer_size 64kb"], chunk=20)

    def test_file_output_with_a_small_ring_is_complete_and_ordered(self):
        client = self._start(self._config(extra=["audit.buffer_size 64kb"]))
        self._commands_audited()
        n = 3000
        for start in range(0, n, 20):
            pipe = client.pipeline(transaction=False)
            for i in range(start, start + 20):
                pipe.set(f"ring{i:05d}", "p" * (i * 37 % 900))
            pipe.execute()
        self._stop()
        keys = [l.split(" key=")[1].split()[0] for l in self._lines()
                if " set result=" in l and " key=ring" in l]
        self.assertEqual(keys, [f"ring{i:05d}" for i in range(n)])

class BatchedWriteTests(WritePathTestBase):
    """Item 5: the writer drains the backlog in batches of audit.write_batch_size."""

    def test_write_batch_size_config(self):
        client = self._start(self._config())
        cfg = "audit.write_batch_size"
        self.assertEqual(int(client.config_get(cfg)[cfg]), 256 * 1024)
        client.config_set(cfg, "1mb")
        self.assertEqual(int(client.config_get(cfg)[cfg]), 1024 * 1024)
        for bad in ("4kb", "65mb", "lots"):
            with self.subTest(value=bad), self.assertRaises(redis.exceptions.ResponseError):
                client.config_set(cfg, bad)
        self.assertEqual(int(client.config_get(cfg)[cfg]), 1024 * 1024)

    def _drain_backlog(self, batch_size, n=8000):
        """Queue ~2 MB while the TCP receiver is stalled, then let it read.
        Returns (received text up to the last SET entry, batches used to
        drain the backlog left once the writer stalled, batches used for all
        of the SET entries)."""
        lsock, lport = self._tcp_sink()
        client = self._start(self._tcp_config(lport, [f"audit.write_batch_size {batch_size}"]))
        lsock.settimeout(10)
        conn, _ = lsock.accept()                         # module connects at startup
        self.addCleanup(conn.close)

        batches_start = client.info("audit")["audit_buffer_writer_batches"]
        pipe = client.pipeline(transaction=False)
        for i in range(n):
            pipe.set(f"bk{i:05d}", "p" * 200)
        pipe.execute()
        time.sleep(0.5)                                  # writer is blocked in send
        batches0 = client.info("audit")["audit_buffer_writer_batches"]

        last = f"key=bk{n - 1:05d} "
        text = self._recv_until(conn, lambda d: _has_line(d, last.encode()))
        self.assertIn(last, text, "not all entries arrived")
        # The INFO calls are audited too. The second one's entry follows the
        # last SET and may be only partly received, so ignore everything
        # after the last SET.
        text = text[:text.index("\n", text.index(last)) + 1]
        time.sleep(0.2)
        batches_end = client.info("audit")["audit_buffer_writer_batches"]

        lines = text.splitlines(keepends=True)
        for line in lines:
            self.assertTrue(line.endswith("\n"))
        keys = [l.split(" key=")[1].split()[0] for l in lines if " key=bk" in l]
        self.assertEqual(keys, [f"bk{i:05d}" for i in range(n)])   # all, in order
        return text, batches_end - batches0, batches_end - batches_start

    def test_large_batch_drains_backlog_in_few_writes(self):
        _, batches, _ = self._drain_backlog("1mb")
        self.assertLessEqual(batches, 6, f"{batches} batches for ~2 MB with 1 MB batches")

    def test_small_batch_needs_many_writes(self):
        # Count from before the SETs: the kernel's socket buffers can take
        # much of the backlog before the writer stalls. No batch is larger
        # than 8 KB, so the SET entries alone need at least this many.
        text, _, batches = self._drain_backlog("8kb")
        set_bytes = sum(len(l.encode()) for l in text.splitlines(keepends=True) if " key=bk" in l)
        self.assertGreaterEqual(batches, set_bytes // 8192,
                                f"{batches} batches for {set_bytes} bytes with 8 KB batches")


    def test_batch_size_larger_than_buffer(self):
        """write_batch_size 1mb with a 64kb buffer: the setting is kept as
        configured, and a batch is limited by what is queued (never more than
        the buffer). Fill the buffer completely while the receiver is stalled,
        then let it read: every entry that arrives is whole, once and in
        order, and arrived + dropped accounts for every command."""
        lsock, lport = self._tcp_sink()
        client = self._start(self._tcp_config(lport, ["audit.buffer_size 64kb",
                                                      "audit.write_batch_size 1mb"]))
        lsock.settimeout(10)
        conn, _ = lsock.accept()                         # module connects at startup
        self.addCleanup(conn.close)
        cfg = "audit.write_batch_size"
        self.assertEqual(int(client.config_get(cfg)[cfg]), 1024 * 1024)
        drops0 = client.info("audit")["audit_buffer_dropped_events"]

        n = 8000
        pipe = client.pipeline(transaction=False)
        for i in range(n):
            pipe.set(f"ob{i:05d}", "q" * (i * 37 % 400))
        pipe.execute()
        time.sleep(0.5)                                  # writer is blocked in send
        info = client.info("audit")
        dropped = info["audit_buffer_dropped_events"] - drops0
        self.assertGreater(dropped, 0, "the 64kb buffer never filled up")
        self.assertLessEqual(info["audit_buffer_peak_used_bytes"], 64 * 1024)
        self.assertGreater(info["audit_buffer_peak_used_bytes"], 64 * 1024 - 4096)
        self.assertEqual(int(client.config_get(cfg)[cfg]), 1024 * 1024)

        # Let the receiver read, wait for the backlog to drain, then send an
        # end marker (sent while the buffer is full, it would be dropped too).
        received = bytearray()
        done = threading.Event()

        def reader():
            conn.settimeout(0.5)
            while not done.is_set():
                try:
                    chunk = conn.recv(1 << 20)
                except socket.timeout:
                    continue
                if not chunk:
                    break
                received.extend(chunk)
                if _has_line(received, b"key=ob-last "):
                    break

        t = threading.Thread(target=reader)
        t.start()
        self.addCleanup(done.set)
        self.assertTrue(self._wait_for(
            lambda: client.info("audit")["audit_buffer_used_bytes"] < 4096, timeout=30),
            "the backlog did not drain")
        client.set("ob-last", "v")
        t.join(timeout=30)
        text = received.decode()
        self.assertIn("key=ob-last ", text, "the end marker did not arrive")
        lines = text.splitlines(keepends=True)
        for line in lines:
            self.assertRegex(line, r"^\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\] \[\w+\] .*\n$")
        keys = [int(l.split(" key=ob")[1].split()[0]) for l in lines
                if " set result=" in l and " key=ob" in l and " key=ob-last" not in l]
        self.assertEqual(keys, sorted(set(keys)), "entries duplicated or out of order")
        self.assertEqual(len(keys) + dropped, n, f"{len(keys)} arrived, {dropped} dropped")

class LockFreeRingTests(WritePathTestBase):
    """Single-producer ring: the main thread publishes without a lock and only
    signals a writer that said it is going to sleep."""

    def test_small_ring_under_pressure_is_exact(self):
        """A 64 KB ring wrapped many times while the main thread outruns the
        writer: every entry is written whole, once and in order, or counted
        as dropped. Never torn, duplicated or reordered."""
        client = self._start(self._config(extra=["audit.buffer_size 64kb",
                                                 "audit.write_batch_size 8kb"]))
        self._commands_audited()
        drops0 = client.info("audit")["audit_buffer_dropped_events"]
        n = 30000
        for start in range(0, n, 5000):
            pipe = client.pipeline(transaction=False)
            for i in range(start, start + 5000):
                pipe.set(f"spsc{i:06d}", "x" * (i * 131 % 1500))
            pipe.execute()
        dropped = client.info("audit")["audit_buffer_dropped_events"] - drops0
        self._stop()

        keys = []
        for line in self._lines():
            self.assertRegex(line, r"^\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\] \[\w+\] .*\n$")
            if " set result=" in line and " key=spsc" in line:
                keys.append(int(line.split(" key=spsc")[1].split()[0]))
        self.assertEqual(keys, sorted(set(keys)), "entries duplicated or out of order")
        self.assertEqual(len(keys) + dropped, n, f"{len(keys)} written, {dropped} dropped")

    def test_queued_entries_are_written_at_shutdown(self):
        """Shutdown right after a burst: the writer drains the ring before exiting."""
        client = self._start(self._config())
        self._commands_audited()
        n = 20000
        pipe = client.pipeline(transaction=False)
        for i in range(n):
            pipe.set(f"drain{i}", "v" * 200)
        pipe.execute()
        self._stop()                               # no pause before shutdown
        written = sum(1 for l in self._lines() if " set result=" in l and " key=drain" in l)
        self.assertEqual(written, n)

    def test_buffer_used_returns_to_zero(self):
        """buffer_used_bytes is derived from the two counters and drains to 0."""
        client = self._start(self._config())
        self._commands_audited()
        pipe = client.pipeline(transaction=False)
        for i in range(5000):
            pipe.set(f"used{i}", "v" * 100)
        pipe.execute()
        # INFO's own entry is queued after its fields are read, so poll.
        self.assertTrue(self._wait_for(
            lambda: client.info("audit")["audit_buffer_used_bytes"] < 1024, timeout=5))
        info = client.info("audit")
        self.assertGreater(info["audit_buffer_peak_used_bytes"], 0)


class FileWriteErrorTests(WritePathTestBase):
    """A failed write to the audit file is counted, shown and warned about
    once, not printed once per batch."""

    @unittest.skipUnless(os.path.exists("/dev/full"), "needs /dev/full")
    def test_failed_file_writes_are_counted_and_warned_once(self):
        client = self._start(self._config(protocol="file /dev/full"))
        for i in range(20):                    # spaced out: several batches
            client.set(f"full{i}", "v")
            time.sleep(0.02)
        self.assertTrue(self._wait_for(
            lambda: client.info("audit")["audit_file_write_errors"] >= 2, timeout=5))
        info = client.info("audit")
        self.assertGreaterEqual(info["audit_total_errors"], info["audit_file_write_errors"])
        self.assertEqual(info["audit_file_status"], "error")
        self.assertLessEqual(info["audit_file_write_errors"], info["audit_buffer_writer_batches"])
        warnings = [l for l in _read(self.server_log).splitlines()
                    if "writing to the audit log file failed" in l]
        self.assertEqual(len(warnings), 1, warnings)
        self.assertIn("No space left on device", warnings[0])

        # A working file clears the error state.
        client.config_set("audit.protocol", f"file {self.audit_log}")
        client.set("after-full", "v")
        self.assertTrue(self._wait_for(lambda: "key=after-full" in _read(self.audit_log)))
        info = client.info("audit")
        self.assertEqual(info["audit_file_status"], "connected")


class TcpOutageBase(WritePathTestBase):
    """Helpers to take a TCP receiver down and bring it back."""

    def _listen(self, port=0):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port))
        s.listen(1)
        s.settimeout(10)
        self.addCleanup(s.close)
        return s, s.getsockname()[1]

    def _start_tcp(self, extra=()):
        lsock, port = self._listen()
        client = self._start(self._tcp_config(port, ["audit.tcp_retry_interval_ms 100", *extra]))
        conn, _ = lsock.accept()                 # module connects at startup
        self.addCleanup(conn.close)
        client.set("before", "v")
        got = self._recv_until(conn, lambda d: b"key=before " in d, timeout=10)
        self.assertIn("key=before ", got)
        return client, lsock, conn, port

    def _go_down(self, lsock, conn):
        conn.close()
        lsock.close()
        time.sleep(0.2)                          # let the FIN arrive

    def _info(self, field):
        return self.client.info("audit")[field]


class TcpOutageTests(TcpOutageBase):
    """While the TCP receiver is down, entries stay in the buffer (with
    tcp_buffer_on_disconnect yes) and are delivered after reconnecting.
    Entries that are discarded are counted in INFO."""

    def test_entries_during_outage_are_delivered_after_reconnect(self):
        client, lsock, conn, port = self._start_tcp()
        self._go_down(lsock, conn)
        wake0 = self._info("audit_buffer_writer_wakeups")
        n = 200
        for i in range(n):
            client.set(f"during{i:04d}", "v")
            time.sleep(0.002)
        time.sleep(0.3)
        self.assertEqual(self._info("audit_tcp_discarded_events"), 0)
        self.assertGreater(self._info("audit_buffer_used_bytes"), 0, "entries were not kept")
        # The writer waits for the next connect attempt; entries do not wake it.
        self.assertLessEqual(self._info("audit_buffer_writer_wakeups") - wake0, 5)

        lsock2, _ = self._listen(port)
        conn2, _ = lsock2.accept()
        self.addCleanup(conn2.close)
        got = self._recv_until(conn2, lambda d: f"key=during{n - 1:04d} ".encode() in d, timeout=15)
        keys = [l.split(" key=")[1].split()[0] for l in got.splitlines()
                if " set result=" in l and " key=during" in l]
        self.assertEqual(keys, [f"during{i:04d}" for i in range(n)])
        self.assertEqual(self._info("audit_tcp_discarded_events"), 0)

    def test_outage_with_buffering_off_discards_and_counts(self):
        client, lsock, conn, port = self._start_tcp(["audit.tcp_buffer_on_disconnect no"])
        self._go_down(lsock, conn)
        n = 50
        for i in range(n):
            client.set(f"lost{i}", "v")
        self.assertTrue(self._wait_for(lambda: self._info("audit_tcp_discarded_events") >= n, timeout=5),
                        f"discarded {self._info('audit_tcp_discarded_events')} of {n}")
        self.assertGreater(self._info("audit_tcp_discarded_bytes"), 0)

        # With buffering off, entries are discarded until a connect attempt
        # (made when there is data, at most every retry interval) succeeds.
        lsock2, _ = self._listen(port)
        lsock2.settimeout(0.05)
        conn2 = None
        deadline = time.time() + 10
        while conn2 is None and time.time() < deadline:
            client.set("knock", "v")
            try:
                conn2, _ = lsock2.accept()
            except socket.timeout:
                pass
        self.assertIsNotNone(conn2, "module did not reconnect")
        self.addCleanup(conn2.close)
        client.set("after", "v")
        got = self._recv_until(conn2, lambda d: b"key=after " in d, timeout=10)
        self.assertIn("key=after ", got)
        self.assertNotIn("key=lost", got)

    def test_entries_are_discarded_once_reconnecting_gives_up(self):
        client, lsock, conn, port = self._start_tcp(["audit.tcp_reconnect_on_failure no",
                                                     "audit.tcp_max_retries 1"])
        self._go_down(lsock, conn)
        n = 50
        for i in range(n):
            client.set(f"gaveup{i}", "v")
        self.assertTrue(self._wait_for(lambda: self._info("audit_tcp_discarded_events") >= n, timeout=5),
                        f"discarded {self._info('audit_tcp_discarded_events')} of {n}")
        self.assertTrue(self._wait_for(lambda: self._info("audit_buffer_used_bytes") < 1024, timeout=5))

    def test_shutdown_during_outage_does_not_hang(self):
        client, lsock, conn, port = self._start_tcp()
        self._go_down(lsock, conn)
        for i in range(100):
            client.set(f"pending{i}", "v")
        time.sleep(0.3)
        self.assertGreater(self._info("audit_buffer_used_bytes"), 0)
        # Time the server, not redis-py: its SHUTDOWN call retries and backs
        # off after the server drops the connection.
        with socket.create_connection(("127.0.0.1", self.port)) as s:
            t0 = time.time()
            s.sendall(b"*2\r\n$8\r\nSHUTDOWN\r\n$6\r\nNOSAVE\r\n")
            self.proc.wait(timeout=10)
        self.assertLess(time.time() - t0, 2)


class BufferFullPolicyTests(TcpOutageBase):
    """audit.buffer_full_policy: drop (default) or block for up to
    audit.buffer_full_timeout_ms when the buffer is full."""

    SMALL = ["audit.buffer_size 64kb"]

    def test_policy_configs(self):
        client = self._start(self._config())
        p, t = "audit.buffer_full_policy", "audit.buffer_full_timeout_ms"
        self.assertEqual(client.config_get(p)[p], "drop")
        self.assertEqual(client.config_get(t)[t], "100")
        client.config_set(p, "block")
        self.assertEqual(client.config_get(p)[p], "block")
        client.config_set(t, "60000")
        self.assertEqual(client.config_get(t)[t], "60000")
        for name, bad in ((p, "wait"), (p, ""), (t, "0"), (t, "60001"), (t, "soon")):
            with self.subTest(config=name, value=bad), self.assertRaises(redis.exceptions.ResponseError):
                client.config_set(name, bad)
        self.assertEqual(client.config_get(p)[p], "block")

    def test_block_keeps_every_entry_through_an_outage(self):
        """64 KB buffer, receiver down: commands wait instead of their
        entries being dropped, and everything arrives once it is back."""
        client, lsock, conn, port = self._start_tcp(
            self.SMALL + ["audit.buffer_full_policy block", "audit.buffer_full_timeout_ms 10000"])
        self._go_down(lsock, conn)
        n, errors = 1500, []

        def work():
            try:
                c = redis.Redis(host="127.0.0.1", port=self.port)
                for i in range(n):
                    c.set(f"blk{i:05d}", "x" * 300)
                c.close()
            except Exception as e:  # pragma: no cover - reported below
                errors.append(e)

        t = threading.Thread(target=work)
        t.start()
        time.sleep(1.0)
        self.assertTrue(t.is_alive(), "commands were not held back by a full buffer")

        lsock2, _ = self._listen(port)
        conn2, _ = lsock2.accept()
        self.addCleanup(conn2.close)
        got = self._recv_until(conn2, lambda d: f"key=blk{n - 1:05d} ".encode() in d, timeout=30)
        t.join(timeout=30)
        self.assertEqual(errors, [])
        keys = [l.split(" key=")[1].split()[0] for l in got.splitlines()
                if " set result=" in l and " key=blk" in l]
        self.assertEqual(keys, [f"blk{i:05d}" for i in range(n)])
        info = client.info("audit")
        self.assertEqual(info["audit_buffer_dropped_events"], 0)
        self.assertGreater(info["audit_buffer_full_waits"], 0)
        self.assertGreater(info["audit_buffer_full_wait_us"], 500000)

    def _fill_while_down(self, policy):
        client, lsock, conn, port = self._start_tcp(
            self.SMALL + [f"audit.buffer_full_policy {policy}", "audit.buffer_full_timeout_ms 20"])
        self._go_down(lsock, conn)
        t0 = time.time()
        for i in range(150):
            client.set(f"full{i}", "x" * 1000)
        return client.info("audit"), time.time() - t0

    def test_block_times_out_then_drops(self):
        info, elapsed = self._fill_while_down("block")
        dropped = info["audit_buffer_dropped_events"]
        self.assertGreater(dropped, 0)
        self.assertGreaterEqual(info["audit_buffer_full_waits"], dropped)
        self.assertGreaterEqual(info["audit_buffer_full_wait_us"], dropped * 20000 * 0.9)
        self.assertGreaterEqual(elapsed, dropped * 0.020 * 0.9)

    def test_drop_policy_never_waits(self):
        info, elapsed = self._fill_while_down("drop")
        self.assertGreater(info["audit_buffer_dropped_events"], 0)
        self.assertEqual(info["audit_buffer_full_waits"], 0)
        self.assertLess(elapsed, 1.0)


if __name__ == "__main__":
    unittest.main()
