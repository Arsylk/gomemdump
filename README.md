# gomemdump

Dump a live Android process's mapped native code and, with `--dex`, its DEX
bytecode. Reading another process's memory requires root on the device.

Build and run on the USB device, even when a wireless device is also connected:

```sh
xmake android-run --usb -- pl.mbank --dex --output /data/local/tmp/mbank_dump
adb -d pull /data/local/tmp/mbank_dump ./mbank_dump
```

The Android build uses `ANDROID_NDK_HOME`. Alternatively, push the built binary
and invoke it directly:

```sh
adb -d push dist/gomemdump-android-arm64 /data/local/tmp/gomemdump-bin
adb -d shell chmod 755 /data/local/tmp/gomemdump-bin
adb -d shell 'su -c "/data/local/tmp/gomemdump-bin --dex --output /data/local/tmp/mbank_dump pl.mbank"'
adb -d pull /data/local/tmp/mbank_dump ./mbank_dump
```

To use a saved maps file such as `/data/local/tmp/mbank_maps`, add
`--maps /data/local/tmp/mbank_maps`. This path is read on the device; memory is
still read from the live process. The saved maps must belong to that same process
and still describe its current mappings. Reading live maps is the default.

The positional target accepts a package name or PID. An optional second
positional argument filters mapped paths by substring, for example `base.apk`.
Use `--serial <serial>` instead of `--usb` in the xmake task to choose a specific
device, and `-v 2` to see filter diagnostics.

APK-backed DEX files are named after their ZIP entries and trimmed to the exact
entry bounds. Native file mappings merge only across adjacent addresses with
continuous file offsets; anonymous allocations remain separate. Shared framework
artifacts and install-time `base.odex`, `base.vdex`, and `base.art` are excluded.
Unreadable pages are zero-filled with a warning. Failed or truncated dumps return
a nonzero exit status and their incomplete output files are removed.
Partial APK DEX mappings are reported as failures. The target resumes after a
dump error, Ctrl-C, or SIGTERM; a target that was already stopped stays stopped.

Run regression checks with:

```sh
go test -race ./...
go vet ./...
```
