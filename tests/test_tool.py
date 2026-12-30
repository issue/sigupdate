# SPDX-FileCopyrightText: 2026 Baris Altuncay
# SPDX-License-Identifier: MIT
"""Makes a key and a signed feed with sigupdate-tool, and checks them."""
import pathlib
import subprocess
import sys
import tempfile

tool = sys.argv[1]


def run(*args, ok=True):
    result = subprocess.run([tool, *map(str, args)], capture_output=True, text=True)
    assert (result.returncode == 0) == ok, (args, result)
    return result.stdout.strip()


with tempfile.TemporaryDirectory() as name:
    folder = pathlib.Path(name)
    key = folder / "key"
    feed = folder / "feed"
    installer = folder / "example-1.2.0.exe"
    installer.write_bytes(b"installer" * 200000)

    public = run("keygen", key)
    run("keygen", key, ok=False)
    run("feed", "example", "1.2.0", installer, feed)
    run("sign", key, feed)
    assert run("verify", public, feed) == "example 1.2.0 is fine"
    other = run("keygen", folder / "other")
    run("verify", other, feed, ok=False)

    installer.write_bytes(b"something else")
    run("verify", public, feed, ok=False)
    run("feed", "example", "1.2 beta", installer, feed, ok=False)
    run("sign", installer, feed, ok=False)
    run("sign", key, installer, ok=False)
    before = key.read_bytes(), installer.read_bytes()
    run("feed", "example", "1.2.0", installer, key, ok=False)
    run("feed", "example", "1.2.0", installer, installer, ok=False)
    assert (key.read_bytes(), installer.read_bytes()) == before
    run(ok=False)
print("ok")
