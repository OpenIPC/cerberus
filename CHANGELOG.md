# Changelog

The version lives in `CERBERUS_VERSION` in `src/cerberus.c` (`MAJOR.MINOR.PATCH`). Binaries are
published only as the [`latest`](https://github.com/OpenIPC/cerberus/releases/latest) release
(see the README); this file is the change history, newest first.

## 0.3.9 — 2026-12-26

- Camex routing fix: install the `/32` device route to `gatewayOverlayIp` (and the tenant subnet
  route via it) on Camex's TUN interface after startup and on watch ticks, so `/32` client TUNs
  outside the gateway's `/24` reach the relay without `ENETUNREACH`.

## 0.3.8 — 2026-12-26

- Load `tun` kernel module (`modprobe tun`, best-effort) before spawning `camex` or `n3n` when
  neither `/dev/net/tun` nor `/dev/camex` exists yet.
- Log the signal or non-zero exit status when `camex` terminates unexpectedly (e.g. `SIGILL`).

## 0.3.7 — 2026-12-24

- Build fix: avoid `-Werror=format-truncation` on aarch64/arm cross-compilers in `apply_directive`
  and `split_host_port`.
- Installer (`install.sh`): auto-install `camex-<arch>-client` into `/usr/sbin/camex` when
  `--camex` is passed or kernel WireGuard is unavailable.

## 0.3.6 — 2026-12-23

- Camex fabric support (`OpenIPC/camex`, MIT): when enrolled into a `Camex` network, `cerberus`
  persists the Camex join material (`serverEndpoint`, `serverPublicKey`, `clientId`, `psk`,
  `gatewayOverlayIp`, `transport`, `keyGeneration`), spawns `camex --mode client --auto`
  (`CERBERUS_CAMEX_BIN`, supporting UDP or TCP and auto-detecting `/dev/net/tun` or `/dev/camex`),
  supervises the child process, handles directive rotation, and pings `gatewayOverlayIp` in-tunnel.
- n3n fabric support: when enrolled into an `N3n` network, `cerberus` persists the n3n join
  material (`community`, `communityKey`, `supernodeEndpoint`, `gatewayOverlayIp`, `username`,
  `password`, `cipher`, `keyGeneration`), writes a `0600` INI config (`CERBERUS_N3N_CONF`, default
  `/var/run/cerberus-n3n.conf`), spawns the external `n3n-edge` binary (`CERBERUS_N3N_BIN`, never
  linked) on `CERBERUS_N3N_IFACE` (`n3n0`), installs `/32` gateway + tenant subnet routes,
  supervises the child process, handles `N3nJoinMaterial` rotation via heartbeat directives, and
  pings `gatewayOverlayIp` in-tunnel.

## 0.3.5 — 2026-12-12

- Sound events (T8): when `CERBERUS_SOUND=1` (`cerberus_sound=1`), the agent reads majestic's raw
  16-bit LE PCM stream (`CERBERUS_AUDIO_URL`, default `http://127.0.0.1/audio.pcm`), computes
  200 ms RMS in dBFS with an adaptive noise floor, and posts signed `kind: "sound"` `started` and
  `ended` episodes with `levelDb` and `thresholdDb` over the same event channel as motion. Off by
  default so cameras without a microphone stay untouched.
- SD-card archive advertisement (T11): setting `CERBERUS_ARCHIVE_PORT` (`cerberus_archive_port`,
  e.g. `80`) includes `{"kind":"Archive","port":…}` in the `services` list sent on `/enroll`,
  enabling the cloud tunnel's HTTP Range archive bridge. Omitted when `0` (the default) for
  compatibility with cameras without an SD card and older coordinators.

## 0.3.4 — 2026-11-13

- The coordinator's `NightModeOn` / `NightModeOff` commands switch majestic into night or day mode
  through its own `/night/on` and `/night/off`, on the same address the snapshot comes from — so a
  majestic with a password is reached with the one already in `cerberus_snapshot_url`, and the log
  names the path, never that address. Like every command there is no answer to the cloud; if
  majestic's automatic mode is on, its light sensor may switch back.

## 0.3.3 — 2026-11-12

- The coordinator's `EnableMotion` command switches majestic's own motion detector on
  (`cli -s .motionDetect.enabled true`, `cli -s .system.plugins true`) and restarts majestic
  (`/etc/init.d/S95majestic restart`, or SIGHUP where the firmware has no such script). Until now
  the cloud's "look for people" switch did nothing on a camera whose detector had not been turned
  on by hand in its web interface. Switching it off stays where it was: in the web interface.

## 0.3.2 — 2026-10-28

- `cerberus status` prints the device's public key and its fingerprint — the same eight groups the
  cloud's panel shows on the device page, so the two can be compared by eye. The fingerprint is
  SHA-256 of the raw key, first 16 bytes in hex: `echo <key> | base64 -d | sha256sum` checks it.
- The public key is kept in the store as `cerberus_device_pubkey` (written once, at the first start
  that derives it), because `status` must not need randomness and deriving the key does. It is
  bound to the private key it came from, so a key replaced by hand shows no fingerprint rather than
  the old one; and a store with no room for it costs a warning, never the camera's start.

## 0.3.1 — 2026-10-17

One release, `latest` (#32), and a version check (#33).

- Releases: one release, `latest`, titled `Cerberus <version>`, published from `master` when
  `CERBERUS_VERSION` changes; the versioned releases `v0.1.0`…`v0.3.0` and their tags are gone,
  their notes are in this file. The download links (`releases/latest/download/<name>`) and the
  files stay the same.
- The version compiled into the binary is `CERBERUS_VERSION` in `src/cerberus.c`; it no longer
  comes from a `v*` tag.
- CI: a pull request that changes the code or the build raises the version and adds its section
  here (#33).

## 0.3.0 — 2026-10-15

- Review fixes: the snapshot URL, the probe subnet, the enrolment JSON, `--help` (PR #12).
- The agent moved into `src/`: `src/cerberus.c` with its own Makefile, so an external build can
  point at it alone (PR #15).
- Release builds link an mbedTLS trimmed to a TLS client, about 45 % smaller, with a TLS check
  per binary (PR #19, #17, #18).
- `cerberus init-script [PATH|-]` writes the BusyBox init script; the installer has the agent
  write `/etc/init.d/S99cerberus` instead of downloading a copy (PR #20, #22).
- One installer: `install.sh --uninstall` takes the agent off; `uninstall.sh` stays as the old
  address of that command (PR #21).

## 0.2.2 — 2026-10-14

- The first frame is taken at the moment of motion, not after the cloud has answered (PR #5).

## 0.2.1 — 2026-10-14

- No more minutes of waiting on the kernel's randomness at start: the random generator is
  seeded on first use only (PR #4).

## 0.2.0 — 2026-10-14

- Motion events: the agent tells the cloud when majestic sees movement, with frames; the motion
  hook only wakes the agent, and a hook that was already there is kept (PR #3).

## 0.1.0 — 2026-10-13

- First release: the cerberus agent (PR #1, #2).
