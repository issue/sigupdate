# sigupdate

A small DLL that updates Windows apps. It looks up the newest version, downloads the installer, checks its
signature and starts it. It has no window of its own: your app shows the texts and the progress.

- Plain C interface, usable from C, C++, C#, Python and others
- Ed25519 signatures, made with a key that only you have
- Needs nothing besides Windows 10 or later; no OpenSSL, no Visual C++ runtime
- MIT licence

It is new and not used in a released app yet.

## Use

```c
sigupdate *u = sigupdate_new("https://example.org/updates/feed", "<public key>", "example", "1.1.0", NULL);

if (sigupdate_check(u) == SIGUPDATE_OK
    && sigupdate_download(u, NULL, NULL) == SIGUPDATE_OK
    && sigupdate_install(u, NULL) == SIGUPDATE_OK) {
    // Quit the app, so the installer can replace it.
}
sigupdate_free(u);
```

The functions block, so call them from a worker thread. `include/sigupdate.h` describes them all, and
`examples/example.c` is a whole program.

## Publish a version

Once, make a key. The private key goes into the file, the public one is printed. Keep a copy of the file in a
safe place: without it, your users have to install the next version by hand.

    sigupdate-tool keygen key.txt

For each version, write the feed and sign it:

    sigupdate-tool feed example 1.2.0 example-1.2.0.exe feed
    sigupdate-tool sign key.txt feed
    sigupdate-tool verify <public key> feed

Upload the installer, `feed` and `feed.sig` to the same folder. With GitHub releases, the address
`https://github.com/<you>/<app>/releases/latest/download/feed` always leads to the newest one.

The key and the signature have the same format as Sparkle's for macOS, so one key works for both.

## What it protects

The feed is signed and holds the app's name, the version, and the size and SHA-512 of the installer. An
installer that was changed, that belongs to another app or that isn't newer is not started. The installer is
checked again right before it starts. Only `.exe` installers work.

It can't protect a computer that already runs malware as the same user. Build your installer so that it loads no
DLLs from its own folder.

Someone who controls the server can still hide a new version. And Windows shows its own warnings for
installers without a code signing certificate; sigupdate doesn't change that.

## Build

    cmake -S . -B build -A x64
    cmake --build build --config Release
    ctest --test-dir build -C Release

On Linux and macOS only the tool and the tests that don't need Windows are built.

[Monocypher](https://monocypher.org) 4.0.3 in `third_party/monocypher` does the cryptography (BSD-2-Clause or CC0-1.0).
