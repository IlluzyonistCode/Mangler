# Mangler

> *Find what works. Fix what is blocked. Undo anything.*

![Python](https://img.shields.io/badge/Python-3776AB.svg?style=flat-square&logo=Python&logoColor=white)  ![Debian](https://img.shields.io/badge/Debian-A81D33.svg?style=flat-square&logo=Debian&logoColor=white)  ![Raspberry%20Pi](https://img.shields.io/badge/Raspberry%20Pi-A22846.svg?style=flat-square&logo=Raspberry-Pi&logoColor=white)  ![Pi-hole](https://img.shields.io/badge/Pi--hole-96060C.svg?style=flat-square&logo=Pi-hole&logoColor=white)

## Overview

Mangler is a single-file console toolkit that keeps blocked services reachable from a home network. It scans many resolvers for IP addresses that actually complete a TLS handshake, writes them into the Pi-hole override, edits the zapret (`nfqws`) hostlist, and decides in sing-box which way each domain travels. Every change is backed up first and rolled back automatically if the check or the restart fails.

---

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Project Structure](#project-structure)
- [Getting Started](#getting-started)
- [Contributing](#contributing)
- [License](#license)

---

## Features

|      | Component         | Details                                                                                                                                                                                                                                                                                                              |
| :--- | :---------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| ⚙️  | **Architecture**  | <ul><li>Interactive console menu: status, domain registry, scan, Pi-hole override, zapret, sing-box routes, capture, wizard, audit, settings, history</li><li>One Python file, state kept in `/etc/mangler/state.json`</li><li>Quick-fix wizard repeats the usual repair path: find working IPs, verify them, write the override, optionally add a proxy route</li></ul>             |
| 🔩  | **Code Quality**  | <ul><li>Standard library plus `colorama`, nothing else to install</li><li>Atomic writes for state, sing-box config and the `nfqws` unit</li><li>Same UI layer as Roundabout, so both tools look and behave alike</li></ul>                                                                                             |
| 📄  | **Documentation** | <ul><li>Built-in help (`12. help`) and `--help` with the exact command used to launch the script</li><li>Registry hints that say what to do next, for example when the registry is empty but Pi-hole already has entries</li><li>Every action is written to a history log</li></ul>                                     |
| 🔌  | **Integrations**  | <ul><li>**Pi-hole** — reads and writes `dns.hosts` through `pihole-FTL --config`</li><li>**zapret / nfqws** — edits `--hostlist-domains` in `nfqws.service`, has a debug mode for testing desync strategies</li><li>**sing-box** — writes `domain_suffix` routes, optional QUIC block, validates with `sing-box check`</li><li>`curl`, `tcpdump`, `systemd` for TLS checks, capture and service control</li></ul> |
| 🧩  | **Modularity**    | <ul><li>Each section works on its own: scan without writing, override without touching zapret</li><li>Presets for Meta, YouTube and Discord, plus any domain typed by hand</li><li>Registry can import what is already configured in Pi-hole, zapret and sing-box</li></ul>                                              |
| ⚡️  | **Performance**   | <ul><li>Scanning runs in a thread pool (16 threads by default)</li><li>Eight UDP resolvers and six DoH resolvers, DoH can be sent through the VPN via a SOCKS proxy</li><li>Quick mode checks only what the domain itself resolves to</li></ul>                                                                        |
| 🛡️  | **Safety**        | <ul><li>Pi-hole read failures stop the operation, so the override is never rewritten from an empty list</li><li>Backups before every change: Pi-hole (last 10), sing-box config, `nfqws` unit</li><li>sing-box config is checked together with `conf.d` and restored if the service does not start</li><li>Debug mode always starts `nfqws` again, even after Ctrl+C</li></ul> |

---

## Project Structure

```
└── Mangler/
    ├── Mangler.py
    ├── LICENSE
    ├── README.md
    └── requirements.txt
```

Files created on the machine at run time:

```
/etc/mangler/
    ├── state.json
    └── pihole_backups/
/etc/sing-box/config.json.bak.*
```

---

## Getting Started

### Prerequisites

- Linux with systemd, run as root
- Python 3.8+
- `colorama` (`python3-colorama` on Debian)
- `curl`
- Optional, each unlocks its own section: `pihole-FTL`, `nfqws` (zapret), `sing-box`, `tcpdump`

Mangler checks the tools at start and tells you which sections are unavailable.

### Installation

```sh
git clone "https://github.com/IlluzyonistCode/Mangler"
cd "Mangler"
sudo apt install python3-colorama
```

### Usage

```sh
sudo python3 Mangler.py
```

Show the usage text without root:

```sh
python3 Mangler.py --help
```

A typical first run: open `2` (domain registry), pick `5` to import what is already configured, then use `3` to scan and `4` to write the working IPs into Pi-hole.

---

## Contributing

- [Report Issues](https://github.com/IlluzyonistCode/Mangler/issues)
- [Submit Pull Requests](https://github.com/IlluzyonistCode/Mangler/pulls)
- [Discussions](https://github.com/IlluzyonistCode/Mangler/discussions)

---

## License

Distributed under the [AGPL-3.0](LICENSE) license.
