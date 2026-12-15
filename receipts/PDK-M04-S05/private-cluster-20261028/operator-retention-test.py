#!/usr/bin/env python3
"""PREPARED ONLY: one future operator-run fixture, not execution authorization.

No SQL, psql, build, provisioning, retry, signal-to-child, or cluster cleanup.
Parent independently owns fresh peer pre/post snapshots and final acceptance.
Run only in an unrecorded terminal as letwir with refreshed task-group membership.
All arguments are NONSECRET. Passwords are read by standard hidden getpass only.
"""

import argparse
import datetime
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import struct
import subprocess
import sys
import time
from urllib.parse import quote, urlencode
import warnings

TASK = "pdk-m04s05-20261028-01"
TASK_DIR = Path("receipts/PDK-M04-S05/private-cluster-20261028")
BINARY = TASK_DIR / "receipt-retention.test-linux"
BINARY_SHA256 = "dc170de45747864f890ac41e0d85181df79d3b265e145d7669230152cdbb567d"
GO_VERSION = "go1.27.0"
TEST = "TestReceiptRetentionAppOnlyIntegration"
SOCKET = "/var/lib/postgresql/" + TASK + "/socket"
PINS = {
    "sql/init.sql": "2f324bbde2481954a443040f006dd2e200201e84df34360a569c96597108b461",
    "sql/governance_roles.sql": "301dfdcdff90c0e09bead31891ff59dae222fe0fe6cab9452aee8ceb1c269742",
    "sql/governance_domain_events_schema.sql": "78c450ce408d0fb9e41c088a1406bb23442c056b8d2f78ed5d48f8979c21dc39",
    "sql/governance_safety_api.sql": "899b2a3c43375fb712409a52cbe67cda4aafdbdb385c18eb5ce3dbb542848de1",
    "scripts/init_test_db.sh": "68098119402bf56ef48aebb252f0c2692e78d5fc7bf6caa5405afa6aed442234",
    "internal/storage/postgres/receipt_retention_integration_test.go": "18f2c0ea7dfc26756e26e7dd33ca9ed26026a46e385e357becdbf0724c2d26da",
}
ATTEMPT = "operator-retention.attempt.jsonl"
RESULT = "operator-retention-result.json"
# No inherited environment entries, including PG*, PADDOCK*, GO*, loader or tracing
# variables. Absolute fd execution needs no PATH lookup; no build tools on PATH.
BASE_ENV = {"HOME": "/nonexistent", "PATH": "/nonexistent", "LANG": "C", "LC_ALL": "C", "TZ": "UTC"}
STOP_REQUESTED = False


class Stop(Exception):
    """A fixed-message failure; never serialize caught exception/driver text."""


def require(condition):
    if not condition:
        raise Stop()


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check_sources(repo):
    for relative, expected in PINS.items():
        require(digest((repo / relative).read_bytes()) == expected)


def uvarint(data, offset):
    value = 0
    for shift in range(0, 70, 7):
        require(offset < len(data))
        byte = data[offset]
        offset += 1
        require(shift != 63 or byte <= 1)
        value |= (byte & 127) << shift
        if byte < 128:
            return value, offset
    raise Stop()


def go_string(data, offset):
    length, start = uvarint(data, offset)
    require(length <= 1024 * 1024 and start + length <= len(data))
    return data[start:start + length], start + length


def check_binary_metadata(data):
    """Read only ELF64 + inline Go buildinfo; never execute metadata tools."""
    require(len(data) >= 64 and data[:7] == b"\x7fELF\x02\x01\x01")
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", data)
    require(header[1] == 2 and header[2] == 62 and header[3] == 1)  # EXEC, amd64
    table, size, count, strings_index = header[6], header[11], header[12], header[13]
    require(size == 64 and 0 < count < 4096 and strings_index < count)
    require(table + size * count <= len(data))
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, table + size * i) for i in range(count)]
    strings = sections[strings_index]
    require(strings[4] + strings[5] <= len(data))
    names = data[strings[4]:strings[4] + strings[5]]
    build_sections = []
    for section in sections:
        require(section[0] < len(names))
        end = names.find(b"\0", section[0])
        require(end >= 0)
        if names[section[0]:end] == b".go.buildinfo":
            require(section[4] + section[5] <= len(data) and section[5] <= 1024 * 1024)
            build_sections.append(data[section[4]:section[4] + section[5]])
    require(len(build_sections) == 1)
    info = build_sections[0]
    require(len(info) >= 32 and info[:16] == b"\xff Go buildinf:\x08\x02")
    version, offset = go_string(info, 32)
    require(version == GO_VERSION.encode("ascii"))
    module, _ = go_string(info, offset)
    # Standard Go module-info framing, not a new attestation/crypto protocol.
    require(module[:16] == bytes.fromhex("3077af0c9274080241e1c107e6d618e6"))
    require(module[-16:] == bytes.fromhex("f932433186182072008242104116d8f2"))
    lines = module[16:-16].decode("utf-8").splitlines()
    require(lines.count("path\tgithub.com/letwir/paddock/internal/storage/postgres.test") == 1)
    settings = {}
    for line in lines:
        if line.startswith("build\t"):
            key, value = line[6:].split("=", 1)
            require(key not in settings)
            settings[key] = value
    for key, expected in {"GOOS": "linux", "GOARCH": "amd64", "CGO_ENABLED": "0", "-buildmode": "exe", "-compiler": "gc"}.items():
        require(settings.get(key) == expected)
    require(settings.get("-tags") == "integration,paddock_test,receipt_retention")


def binary_bytes(fd):
    require(stat.S_ISREG(os.fstat(fd).st_mode))
    require(0 < os.fstat(fd).st_size <= 128 * 1024 * 1024)
    os.lseek(fd, 0, os.SEEK_SET)
    chunks = []
    total = 0
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        total += len(chunk)
        require(total <= 128 * 1024 * 1024)
        chunks.append(chunk)
    data = b"".join(chunks)
    require(digest(data) == BINARY_SHA256)
    return data


def make_dsn(role, password):
    require(role in ("paddock_migrator", "paddock_app") and bool(password))
    query = urlencode({"host": SOCKET, "port": "55485", "sslmode": "disable", "connect_timeout": "5", "application_name": TASK}, quote_via=quote, safe="")
    return "postgresql://" + role + ":" + quote(password, safe="") + "@/paddock_test?" + query


class PrivateOutput:
    """Keep <=1024 bytes of unfinished line; never expose/hash/save driver output.

    Only the exact Go verbose RUN, named PASS, final PASS sequence is accepted.
    List mode accepts exactly the single requested test name. Any extra output,
    SKIP, missing newline, empty output, overlong line or >64KiB total fails closed.
    """

    def __init__(self, listing=False):
        self.listing = listing
        self.buffer = bytearray()
        self.total = 0
        self.step = 0
        self.invalid = False

    def feed(self, data):
        self.total += len(data)
        if self.invalid or self.total > 65536:
            self.invalid = True
            self.buffer.clear()
            return
        for byte in data:
            if byte == 10:
                line = bytes(self.buffer)
                self.buffer.clear()
                if self.listing:
                    match = self.step == 0 and line == TEST.encode("ascii")
                elif self.step == 0:
                    match = line == ("=== RUN   " + TEST).encode("ascii")
                elif self.step == 1:
                    match = re.fullmatch(rb"--- PASS: " + TEST.encode("ascii") + rb" \([0-9]+\.[0-9]+s\)", line) is not None
                else:
                    match = self.step == 2 and line == b"PASS"
                if not match or b"SKIP" in line:
                    self.invalid = True
                    return
                self.step += 1
            else:
                self.buffer.append(byte)
                if len(self.buffer) > 1024:
                    self.invalid = True
                    self.buffer.clear()
                    return

    def passed(self):
        return not self.invalid and not self.buffer and self.step == (1 if self.listing else 3)


def write_record(fd, value):
    data = (json.dumps(value, sort_keys=True) + "\n").encode("ascii")
    while data:
        written = os.write(fd, data)
        require(written > 0)
        data = data[written:]
    os.fsync(fd)


def exclusive_file(path):
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        parent_fd = os.open(str(path.parent), os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
        return fd
    except Exception:
        os.close(fd)
        raise  # Leave the consumed path intact, never unlink/retry.


def save_result(directory, report):
    fd = exclusive_file(directory / RESULT)
    try:
        write_record(fd, report)
    finally:
        os.close(fd)


def request_stop(_signum, _frame):
    global STOP_REQUESTED
    STOP_REQUESTED = True  # Never forward a signal to the child.


def emergency_reap(child):
    """Selector-independent UNCERTAIN sink; retain the pipe until proven reaped.

    Recovery errors are deliberately contained, not acceptance evidence. If both
    poll/wait or nonblocking setup/read keep failing, retain custody indefinitely.
    No userspace handler can promise survival of SIGKILL/host/interpreter death.
    """
    while True:
        try:
            code = child.poll()
            if code is not None:
                break
        except BaseException:
            try:
                code = child.wait(timeout=0)
                if code is not None:
                    break
            except BaseException:
                pass  # Still UNCERTAIN; never infer reaping from an exception.
        try:
            fd = child.stdout.fileno()
            os.set_blocking(fd, False)
            os.read(fd, 4096)  # Discard privately; never block on a failed setup.
        except BaseException:
            pass  # Keep the live pipe even if it cannot currently be drained.
        try:
            time.sleep(0.1)
        except BaseException:
            pass  # Interrupted recovery must not abandon the child.
    try:
        child.stdout.close()  # Only after poll/wait positively established reaping.
    except BaseException:
        pass  # Recovery stays terminal UNCERTAIN; cleanup cannot restore PASS.
    return code


def monitor(child, parser, seconds, uncertain):
    """All setup/observation/cleanup failures are terminal UNCERTAIN, never PASS."""
    selector = None
    marked = False
    code = None
    good = False

    def mark_uncertain():
        nonlocal marked
        if not marked:
            marked = True  # Latch before persistence, which may itself fail.
            try:
                uncertain(child.pid, code is None)
            except BaseException:
                try:
                    print("UNCERTAIN: status persistence failed; preserve child and cluster.", flush=True)
                except BaseException:
                    pass  # Retain custody even if reporting is unavailable.

    try:
        deadline = time.monotonic() + seconds
        eof = False
        selector = selectors.DefaultSelector()
        os.set_blocking(child.stdout.fileno(), False)
        selector.register(child.stdout, selectors.EVENT_READ)
        while True:
            code = child.poll()
            if STOP_REQUESTED or time.monotonic() >= deadline:
                mark_uncertain()
                break
            if code is not None and eof:
                good = parser.passed()
                break
            for key, _ in selector.select(0.1):
                data = os.read(key.fd, 4096)
                if data:
                    parser.feed(data)
                else:
                    selector.unregister(key.fileobj)
                    eof = True
            if eof and code is None:
                time.sleep(0.1)
    except BaseException:
        mark_uncertain()
    finally:
        if selector is not None:
            try:
                selector.close()
            except BaseException:
                mark_uncertain()
    if not marked:
        try:
            child.stdout.close()  # Normal loop exits only with positive reaping.
        except BaseException:
            mark_uncertain()
    if marked:
        return emergency_reap(child), False, True
    return code, good, False


def launch(fd, arguments, env):
    # Execute the already opened, hash-checked binary, never a shell/path lookup.
    return subprocess.Popen(["/proc/self/fd/" + str(fd)] + arguments, env=env,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, pass_fds=(fd,), start_new_session=True)


def hidden_fixture(fd):
    env = dict(BASE_ENV)
    migrator_password = app_password = None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            migrator_password = getpass.getpass("Existing paddock_migrator password (hidden): ")
            app_password = getpass.getpass("Existing paddock_app password (hidden): ")
        require(0 < len(migrator_password) <= 1024 and 0 < len(app_password) <= 1024)
        require(migrator_password != app_password)
        require(not STOP_REQUESTED)
        env["PADDOCK_DB_URL"] = make_dsn("paddock_migrator", migrator_password)
        env["PADDOCK_APP_DB_URL"] = make_dsn("paddock_app", app_password)
        env["PADDOCK_RECEIPT_RETENTION_INTEGRATION"] = "1"
        return launch(fd, ["-test.run=^" + TEST + "$", "-test.v=true", "-test.count=1", "-test.parallel=1", "-test.timeout=120s"], env)
    finally:
        # Drop Python references promptly, including on launch/prompt failure.
        # Python/OS cannot promise zeroization, swapped-memory or root secrecy.
        env.clear()
        migrator_password = app_password = None


class NonsecretParser(argparse.ArgumentParser):
    def error(self, _message):
        self.exit(2, "STOP: invalid nonsecret arguments; see --help.\n")


def main():
    parser = NonsecretParser(description=__doc__)
    parser.add_argument("--repo", required=True, help="absolute source repository; NONSECRET")
    parser.add_argument("--expected-binary-sha256", required=True, help="parent-reviewed NONSECRET SHA256; must match pinned binary")
    parser.add_argument("--approved-fixture-cred-cleanup", action="store_true", help="operator attests separate exact approval already obtained")
    parser.add_argument("--parent-preflight-confirmed", action="store_true", help="fresh independent peer snapshot/identity/global-empty/ACL/exclusive-use gates passed")
    args = parser.parse_args()
    attempt_fd = binary_fd = None
    child = None
    report_saved = False
    directory = None
    report = {"schema": "paddock.operator-retention/1", "task": TASK, "status": "FAILED", "started_utc": utc_now(),
              "binary_sha256": BINARY_SHA256, "source_sha256": PINS, "go_version": GO_VERSION,
              "target": TEST, "named_list_pass": False, "fixture_invocations": 0,
              "fixture_exit_code": None, "named_run_pass": False, "child_pid": None,
              "parent_postflight": "NOT_PERFORMED_BY_RUNNER", "ci_attestation": False}

    def uncertain(pid, unreaped):
        nonlocal report_saved
        report.update(status="UNCERTAIN", child_pid=pid, unreaped_at_watchdog=unreaped, finished_utc=utc_now())
        write_record(attempt_fd, {"event": "UNCERTAIN", "pid": pid, "unreaped": unreaped, "utc": utc_now()})
        save_result(directory, report)
        report_saved = True
        print("UNCERTAIN: child PID " + str(pid) + "; preserve cluster; waiting without signals or retry.", flush=True)

    try:
        require(args.approved_fixture_cred_cleanup and args.parent_preflight_confirmed)
        require(args.expected_binary_sha256 == BINARY_SHA256)
        require(sys.platform == "linux" and os.uname().machine == "x86_64")
        import grp
        import pwd
        import resource
        require(os.getuid() == os.geteuid() == pwd.getpwnam("letwir").pw_uid != 0)
        require(grp.getgrnam(TASK).gr_gid in set(os.getgroups()) | {os.getgid()})
        require(all(os.isatty(fd) for fd in (0, 1, 2)))
        require(not Path("/nonexistent").exists())  # No default ~/.pgpass/service file.
        repo = Path(args.repo)
        require(repo.is_absolute())
        repo = repo.resolve(strict=True)
        directory = repo / TASK_DIR
        require(Path(__file__).resolve(strict=True) == directory / "operator-retention-test.py")
        require(directory.resolve(strict=True) == directory)
        check_sources(repo)
        require(not (directory / RESULT).exists() and not (directory / RESULT).is_symlink())
        binary_fd = os.open(str(repo / BINARY), os.O_RDONLY | os.O_NOFOLLOW)
        check_binary_metadata(binary_bytes(binary_fd))
        # The first workspace/runtime effect consumes this one-shot. Never remove
        # or truncate the marker, including failed lists/prompts/launches.
        attempt_fd = exclusive_file(directory / ATTEMPT)
        write_record(attempt_fd, {"event": "ATTEMPT_CONSUMED", "task": TASK, "utc": utc_now(), "binary_sha256": BINARY_SHA256})
        os.umask(0o077)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, request_stop)
        require(not STOP_REQUESTED)
        # List invocation has NO credentials, NO opt-in and NO test bodies.
        child = launch(binary_fd, ["-test.list=^" + TEST + "$"], dict(BASE_ENV))
        report["child_pid"] = child.pid
        write_record(attempt_fd, {"event": "LIST_CHILD", "pid": child.pid, "utc": utc_now()})
        code, good, unknown = monitor(child, PrivateOutput(listing=True), 10, uncertain)
        if unknown:
            return 2
        require(code == 0 and good)
        report["named_list_pass"] = True
        child = None
        require(input("Only after exact fixture+CRED+prefix-cleanup approval and fresh parent preflight, type " + TASK + ":fixture: ") == TASK + ":fixture")
        require(not STOP_REQUESTED)
        check_sources(repo)
        check_binary_metadata(binary_bytes(binary_fd))
        child = hidden_fixture(binary_fd)
        report.update(child_pid=child.pid, fixture_invocations=1)
        write_record(attempt_fd, {"event": "FIXTURE_CHILD", "pid": child.pid, "utc": utc_now()})
        code, good, unknown = monitor(child, PrivateOutput(), 135, uncertain)
        if unknown:
            return 2
        report.update(fixture_exit_code=code, named_run_pass=(code == 0 and good), finished_utc=utc_now())
        if code == 0 and good:
            report["status"] = "FIXTURE_PASS_PENDING_PARENT_READBACK"
        save_result(directory, report)
        report_saved = True
        print(report["status"] + ": parent independent postflight/review still required.", flush=True)
        return 0 if code == 0 and good else 1
    except (Exception, KeyboardInterrupt):
        # Never format exceptions, argv, environment or arbitrary private output.
        try:
            if attempt_fd is not None and not report_saved:
                # A failed poll is not proof of exit; any owned child is treated
                # conservatively until the selector-independent sink reaps it.
                report.update(status="UNCERTAIN" if child is not None else "FAILED", finished_utc=utc_now())
                if child is not None:
                    report["child_pid"] = child.pid
                try:
                    write_record(attempt_fd, {"event": report["status"], "pid": report["child_pid"], "utc": utc_now()})
                    save_result(directory, report)
                    report_saved = True
                except (Exception, KeyboardInterrupt):
                    print("UNCERTAIN: status persistence failed; preserve marker, known child and cluster.", flush=True)
        finally:
            if child is not None:
                # Never re-enter the failed selector path, even if reporting fails.
                emergency_reap(child)
        print("STOP: no acceptance claim; preserve cluster and attempt marker; no retry.", flush=True)
        return 1
    finally:
        if binary_fd is not None:
            os.close(binary_fd)
        if attempt_fd is not None:
            os.close(attempt_fd)


if __name__ == "__main__":
    sys.exit(main())
