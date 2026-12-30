# SPDX-FileCopyrightText: 2026 Baris Altuncay
# SPDX-License-Identifier: MIT
"""Updates from a server on this computer through the DLL."""
import ctypes
import functools
import http.server
import pathlib
import shutil
import subprocess
import sys
import tempfile
import threading
import time

dll = ctypes.CDLL(str(pathlib.Path(sys.argv[1]).resolve()))
tool, fake_installer = sys.argv[2:4]
OK, NO_UPDATE, CANCELLED, NETWORK, SIGNATURE, USAGE = 0, 1, 2, -2, -3, -1
Progress = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_int)
dll.sigupdate_new.restype = ctypes.c_void_p
dll.sigupdate_new.argtypes = [ctypes.c_char_p] * 5
dll.sigupdate_version.restype = ctypes.c_char_p
dll.sigupdate_version.argtypes = [ctypes.c_void_p]
dll.sigupdate_check.argtypes = [ctypes.c_void_p]
dll.sigupdate_download.argtypes = [ctypes.c_void_p, Progress, ctypes.c_void_p]
dll.sigupdate_install.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
dll.sigupdate_free.argtypes = [ctypes.c_void_p]
dll.sigupdate_cancel.argtypes = [ctypes.c_void_p]
dll.sigupdate_cancel.restype = None
dll.sigupdate_free.restype = None


def run(*args):
    return subprocess.run([tool, *map(str, args)], check=True, capture_output=True, text=True).stdout.strip()


class Handler(http.server.SimpleHTTPRequestHandler):
    # /moved/x redirects to /x, as GitHub's downloads do.
    def do_GET(self):
        if self.path == "/stalled":
            time.sleep(8)
        elif self.path.startswith("/moved/"):
            self.send_response(302)
            self.send_header("Location", self.path[len("/moved"):])
            self.end_headers()
        else:
            super().do_GET()

    def log_message(self, *args):
        pass


with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as name:
    folder = pathlib.Path(name)
    served = folder / "served"
    served.mkdir()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Handler, directory=str(served)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"

    installer = served / "example-1.2.0.exe"
    shutil.copy(fake_installer, installer)
    public = run("keygen", folder / "key")
    run("feed", "example", "1.2.0", installer, served / "feed")
    run("sign", folder / "key", served / "feed")

    def new(version="1.1.0", path="/feed", place="Prüfung"):
        u = dll.sigupdate_new(f"{base}{path}".encode(), public.encode(), b"example", version.encode(),
                              str(folder / place).encode())
        assert u
        return u

    assert not dll.sigupdate_new(b"http://example.org/feed", public.encode(), b"example", b"1.0", None)

    u = new(path="/moved/feed")
    assert dll.sigupdate_install(u, None) == USAGE
    assert dll.sigupdate_check(u) == OK
    assert dll.sigupdate_version(u) == b"1.2.0"
    seen = []
    assert dll.sigupdate_download(u, Progress(lambda user, percent: seen.append(percent)), None) == OK
    assert seen[-1] == 100, seen
    marker = folder / "started ü.txt"
    assert dll.sigupdate_install(u, f'"{marker}" "it runs"'.encode()) == OK
    for _ in range(100):
        if marker.exists() and marker.read_text() == "it runs":
            break
        time.sleep(0.1)
    assert marker.read_text() == "it runs"
    dll.sigupdate_free(u)

    # Changed after the download.
    u = new(place="b")
    assert dll.sigupdate_check(u) == OK
    assert dll.sigupdate_download(u, Progress(), None) == OK
    [downloaded] = (folder / "b").glob(f"sigupdate-example-*/{installer.name}")
    with open(downloaded, "ab") as file:
        file.write(b"x")
    assert dll.sigupdate_install(u, None) == SIGNATURE
    assert dll.sigupdate_install(u, None) == USAGE
    assert dll.sigupdate_download(u, Progress(), None) == OK
    marker = folder / "second.txt"
    assert dll.sigupdate_install(u, f'"{marker}" x'.encode()) == OK
    for _ in range(100):
        if marker.exists():
            break
        time.sleep(0.1)
    assert marker.exists()
    dll.sigupdate_free(u)

    u = new(version="1.2.0", place="c")
    assert dll.sigupdate_check(u) == NO_UPDATE
    dll.sigupdate_free(u)
    u = new(path="/missing", place="c")
    assert dll.sigupdate_check(u) == NETWORK
    dll.sigupdate_free(u)

    # The server doesn't answer.
    u = new(path="/stalled", place="c")
    threading.Timer(0.5, dll.sigupdate_cancel, [u]).start()
    start = time.monotonic()
    assert dll.sigupdate_check(u) == CANCELLED
    assert time.monotonic() - start < 3
    dll.sigupdate_free(u)

    with open(installer, "ab") as file:
        file.write(b"x")
    u = new(place="d")
    assert dll.sigupdate_check(u) == OK
    assert dll.sigupdate_download(u, Progress(), None) == SIGNATURE
    dll.sigupdate_free(u)
print("ok")
