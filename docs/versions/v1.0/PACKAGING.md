# ARGUS 1.0.0.dev0 preview packages

These packages are **development previews** for the ARGUS capstone. They have
not passed the EVE-NG live-capture and active-prevention release gates. Active
response remains off unless explicitly enabled with signed configuration.

## Package choices

| Asset | Intended use |
| --- | --- |
| `argus-1.0.0.dev0-windows-x64-preview.zip` | Portable Windows GUI, replay, and local v1 API. No Linux AF_PACKET live sensor. |
| `argus-1.0.0.dev0-linux-x86_64-preview.tar.gz` | Portable Linux GUI, replay, API, and AF_PACKET sensor. Built on Ubuntu 22.04; test on the exact Arch/Kali guest before relying on it. |
| `argus_security-1.0.0.dev0-py3-none-any.whl` | Python installation on supported Windows/Linux hosts; optional `gui` and `v1` dependencies are needed for those functions. |
| `argus_security-1.0.0.dev0.tar.gz` | Source distribution for rebuilding in another environment. |
| `SHA256SUMS` | SHA-256 digests of the four package files. |

Unpack the Windows zip and use `run-argus-gui.cmd` or `run-argus-v1.cmd`.
Unpack the Linux archive and use `./run-argus-gui.sh` or
`./run-argus-v1.sh --help`. Run `argus/argus --self-test` to check packaged
rule data and GUI imports. The v1 launcher accepts `validate-rule`, `replay`,
`serve`, and `live` subcommands. For example:

```sh
./run-argus-v1.sh validate-rule rules/ssh_bruteforce_v1.json
./run-argus-v1.sh serve --database ./argus-v1.sqlite
```

For a Python installation, create a virtual environment first. Install the
wheel with the `gui` and `v1` extras when those functions are needed. Python
3.11 or newer is required. The wheel is platform independent; its dependencies
are downloaded separately by pip.

The Linux portable build still needs the host's system libraries, a graphical
session for the GUI, and `CAP_NET_RAW` for AF_PACKET capture. Its optional CUDA
library is **not** included. The Windows package does not provide Linux packet
capture or nftables mitigation. The EVE-NG plan uses CPU inference unless a
compatible GPU is independently demonstrated.

## Verification and release process

The package workflow runs the Python suite, builds the wheel and source archive,
builds each portable bundle on its own operating system, runs the executable
self-test, and produces checksums. A GitHub prerelease is published only after
all build jobs succeed for the annotated `v1.0.0-dev.0` tag. Check `SHA256SUMS`
after downloading. The source tag remains `1.0.0.dev0`; no stable v1.0 claim is
made by this preview.
