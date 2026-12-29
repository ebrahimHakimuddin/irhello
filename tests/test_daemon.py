"""Talks to a real irhellod running inside the namespace set up by run.sh. No camera is configured."""
import os, socket, subprocess, sys, time

daemon, sock, user = sys.argv[1:4]
failures = 0


def check(ok, what):
    global failures
    if not ok:
        print("FAIL", what)
        failures += 1


def connect():
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(5)
    s.connect(sock)
    return s


def ask(line, s=None):
    s = s or connect()
    try:
        s.sendall(line.encode() + b"\n")
    except BrokenPipeError:
        pass
    out = b""
    try:
        while chunk := s.recv(4096):
            out += chunk
    except ConnectionResetError:
        pass
    return out.decode()


def as_uid(uid, fn):
    """Runs fn in a child with another uid and returns its string result."""
    r, w = os.pipe()
    if (pid := os.fork()) == 0:
        os.setgroups([]); os.setresgid(uid, uid, uid); os.setresuid(uid, uid, uid)
        try:
            os.write(w, str(fn()).encode())
        finally:
            os._exit(0)
    os.close(w)
    out = os.read(r, 4096).decode()
    os.waitpid(pid, 0)
    return out


def hold(uid, n):
    """Child that opens n idle connections and keeps them until killed."""
    r, w = os.pipe()
    if (pid := os.fork()) == 0:
        os.setgroups([]); os.setresgid(uid, uid, uid); os.setresuid(uid, uid, uid)
        keep = [connect() for _ in range(n)]
        time.sleep(0.05)
        os.write(w, b"x")
        time.sleep(5)
        os._exit(len(keep) * 0)
    os.close(w)
    os.read(r, 1)
    return pid


p = subprocess.Popen([daemon, "--socket", sock])
for _ in range(200):
    if os.path.exists(sock):
        break
    time.sleep(0.1)
time.sleep(0.2)

check(ask("PING") == "PONG\n", "ping")
status_resp = ask("STATUS")
check("STORE_FORMAT=v4-aes256gcm\n" in status_resp and status_resp.endswith("END\n"), "status reports v4 store")

# per-user cap: the third connection of one user is turned away at once, others still get in
held = [hold(1, 2)]
t0 = time.monotonic()
check(as_uid(1, lambda: ask("PING")) == "BUSY\n" and time.monotonic() - t0 < 0.3, "third connection of a user")
check(as_uid(2, lambda: ask("PING")) == "PONG\n", "other user while one user is at the cap")
held += [hold(2, 2), hold(3, 2)]
check(as_uid(4, lambda: ask("PING")) == "BUSY\n", "users cannot take the last slots")
check(ask("PING") == "PONG\n", "root still gets in")
time.sleep(0.8)  # idle connections are dropped after 500 ms
check(as_uid(1, lambda: ask("PING")) == "PONG\n", "slots are released")
for pid in held:
    os.kill(pid, 9)
    os.waitpid(pid, 0)

# malformed and foreign requests never reach the scanner
for req in (f"VERIFY {user}", f"VERIFY {user} bad;svc", f"VERIFY {user} \x1b[31m", f"VERIFY {user} kde extra",
            "VERIFY ../x kde", f"VERIFY {user} " + "a" * 65, "nonsense", "x" * 400):
    check(ask(req) == "SKIP\n", f"rejects {req[:40]!r}")
check(as_uid(1, lambda: ask(f"VERIFY {user} kde")) == "SKIP\n", "cross-user request")
check(as_uid(1, lambda: ask(f"LIST {user}")) == "END\n", "cross-user list")

# An exception inside a request (here: symlink loop in the store) must not take the daemon down
os.symlink(f"{user}.faces", f"/etc/irhello/users/{user}.faces")
check(ask(f"LIST {user}") == "", "request that throws is dropped")
for _ in range(20):
    ask(f"LIST {user}")
check(p.poll() is None and ask("PING") == "PONG\n", "daemon survives, no slot leaked")

p.terminate()
check(p.wait(10) == 0, "clean shutdown")
print("ok" if not failures else f"{failures} failed")
sys.exit(failures != 0)
