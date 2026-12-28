<div align="center">

# 🍎 scrumpy

**Download Apple updates once, then share them with every device on your network.**

[![CI](https://github.com/ofawx/scrumpy/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ofawx/scrumpy/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
[![MIT licence](https://img.shields.io/badge/licence-MIT-green)](https://github.com/ofawx/scrumpy/blob/main/LICENSE)

</div>

scrumpy is a lightweight Apple [Content Caching](https://support.apple.com/guide/deployment/intro-to-content-caching-depde72e125f/web) server for non-Mac hosts. macOS has one built in, but it needs a Mac that's always on. scrumpy runs on a Linux server or in Docker instead.

I develop iOS apps on slow Australian internet, and keeping all my test devices up to date took hours. Now each update only has to download once.

**Why "scrumpy"?** It's a rough, strong cider from England's West Country, traditionally made from whatever apples were lying around. *Scrumping* is pinching apples from someone else's orchard. This keeps a local stash of Apple's.

## How it works
1. scrumpy registers with Apple as a cache for your network
2. Your devices ask Apple for a nearby cache and find scrumpy, with no setup on the devices
3. The first device to want a file, or part of one, downloads it through scrumpy, which keeps a copy
4. Every device after that gets it at local network speed

## Features
- **Caches** macOS and iOS updates, App Store apps and iCloud files
- **Dashboard** showing traffic, devices and what's in the cache
- **Works with other caches**, sharing everything except iCloud files between them

## Quick start
Devices find caches through Apple, so scrumpy must register. This requires the hardware identity of an **Intel** Mac. Apple rejects Apple Silicon.

1. On the Intel Mac, run `python3 nac_export.py` ([download it](https://github.com/ofawx/scrumpy/blob/main/src/scrumpy/nac_export.py)). This creates `hardware.plist`
2. On the server:
   ```sh
   pip install scrumpy
   scrumpy nac-setup hardware.plist
   scrumpy check
   echo '{"register": true}' > config.json
   scrumpy -c config.json
   ```

Dashboard: <http://localhost:49558/dashboard>

Keep `hardware.plist` private, and don't share one identity between many caches.

To try it without registering, run `scrumpy` and download something through it. The second request is served from the cache:

```sh
curl -O 'http://localhost:49558/some/file.pkg?source=swcdn.apple.com&sourceScheme=https'
```

## Config
See [config.example.json](https://github.com/ofawx/scrumpy/blob/main/config.example.json). All settings are optional.

| Setting | Default | |
| --- | --- | --- |
| `listen_host` | `0.0.0.0` | |
| `listen_port` | `49558` | |
| `data_dir` | User cache folder | Or `SCRUMPY_DATA_DIR` |
| `cache_limit_bytes` | 10 GiB | Least recently used files are removed first |
| `reserved_disk_bytes` | 2 GB | Free disk space to keep. Cached files are removed when it runs low |
| `admin_password` | | Or `SCRUMPY_PASSWORD`. Management is localhost only without one |
| `register` | `false` | Register with Apple |
| `addresses` | Detected | Addresses to register, e.g. `["192.168.1.5/24"]` |
| `networks` | `[]` | Extra client networks, e.g. `["192.168.2.0/24"]` |
| `fallback` | `false` | Also serve the rest of your public IP when no other cache is preferred |
| `refuse_other_networks` | `false` | Refuse downloads to clients outside `addresses` and `networks`. Needs `addresses`. Apple's cache doesn't do this |
| `public_ranges` | `[]` | For several public IPs, e.g. `["203.0.113.10-203.0.113.19"]`. Needs [DNS records](https://github.com/ofawx/scrumpy/blob/main/docs/install.md#several-public-ips) |
| `parents` | `[]` | Caches to download from before Apple, e.g. `["192.168.1.6:49558"]` |
| `parent_policy` | `round-robin` | Or `first-available`, `random`, `sticky-available`, `url-path-hash` |
| `nac_dir` | `~/.local/share/scrumpy/nac` | Or `SCRUMPY_NAC_DIR` |
| `allow_personal_caching` | `true` | Cache iCloud files |
| `allow_listed_hosts`, `allow_listed_domains` | Fetched from Apple | Replaces Apple's list |
| `deny_listed_hosts`, `deny_listed_domains` | `[]` | Overrides the allow list |
| `allow_all_hosts` | `false` | Testing only, this is an open proxy |
| `upstream_timeout` | `30` | Seconds |

The dashboard uses plain HTTP, so use a unique password.

See [Install](https://github.com/ofawx/scrumpy/blob/main/docs/install.md) for Docker, systemd and troubleshooting.

## Development
```sh
pip install -e '.[dev]'
pytest
ruff check
```

## Licence
[MIT](https://github.com/ofawx/scrumpy/blob/main/LICENSE). Not affiliated with Apple. No Apple software is included, but `nac-setup` downloads a file from Apple which is subject to [Apple's licence](https://www.apple.com/legal/sla/docs/OSX1082.pdf). You are responsible for complying with it.
