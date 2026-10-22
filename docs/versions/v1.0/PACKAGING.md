# ARGUS 1.0.0.dev1 desktop preview packages

These are capstone development previews. EVE-NG live capture, host firewall
prevention, Arch/Kali compatibility, and measured acceptance gates still need
testing before a stable 1.0 release.

## Package choices

| Asset | Use |
| --- | --- |
| `argus-1.0.0.dev1-windows-x64-preview.zip` | One-file Windows `argus.exe` with desktop UI, offline replay, API, and benchmark command. Linux AF_PACKET live capture is unavailable on Windows. |
| `argus-1.0.0.dev1-linux-x86_64-preview.tar.gz` | One-file Linux `argus` with the desktop UI and Linux AF_PACKET sensor. Built on Ubuntu 22.04; validate on the exact guest OS. |
| `argus_security-1.0.0.dev1-py3-none-any.whl` | Python package for supported Windows/Linux hosts. Install the `gui` and `v1` extras for the corresponding features. |
| `argus_security-1.0.0.dev1.tar.gz` | Source distribution. |
| `SHA256SUMS` | Package checksums. |

Extract the archive before launching. Double-click `argus.exe` on Windows, or
run `./argus` from a Linux graphical session. The executable opens the UI by
default. The included `run-argus-gui` and `run-argus-v1` scripts remain as
convenience launchers. `argus --self-test` creates the packaged Qt window
offscreen and checks the bundled rules.

The Live tab starts an IDS-only AF_PACKET sensor within the desktop process on
Linux. Select the capture interface, protected host IP, and one OpenSSH auth
source. A readable `auth.log` or `journalctl` unit is needed to detect failed
SSH logins because SSH packets are encrypted. Without it, network-only port
scans can still be detected. The UI shows capture loss, processing p99, ML
backend, and terminal alerts. Firewall prevention is disarmed in this desktop
preview; the signed, opt-in CLI path remains available for isolated host tests.

Linux live capture needs `CAP_NET_RAW` and host GUI libraries, including Qt's
EGL/XCB dependencies. Do not run an untrusted one-file bundle with elevated
privileges. Prepare a dedicated EVE guest, verify `SHA256SUMS`, and follow the
[EVE-NG test plan](EVE_NG_TEST_PLAN.md) before granting capture capability.
CUDA is optional and falls back to CPU if the library is absent or fails.

The embedded command dispatcher remains available:

```sh
./argus v1 validate-rule rules/ssh_bruteforce_v1.json
./argus v1 serve --database ./argus-v1.sqlite
./argus benchmark freeze evaluation-manifest.json evaluation.lock.json
./argus benchmark evaluate evaluation.lock.json results/
```

The Python installation uses `argus-v1`, `argus-train-model`, `argus-sign`, and
`argus-benchmark` console commands. Python 3.11 or newer is required.

## Release checks

The package workflow runs the Python suite, constructs the Qt desktop offscreen
on both build platforms, builds each one-file executable on its own operating
system, runs the packaged self-test, and generates `SHA256SUMS`. It publishes
the `v1.0.0-dev.1` prerelease only after all build jobs pass. A
passing build is not evidence of a successful EVE-NG live trial.
