# scrumpy
A lightweight Apple Content Caching server for non-Mac hosts.

I develop iOS apps on slow Australian internet, and keeping all my test devices up to date took hours.

Caches macOS and iOS updates, App Store apps and iCloud files on your network. Python 3.10+, no dependencies.

## Quick start
Devices find caches through Apple, so scrumpy must register. This requires the hardware identity of an **Intel** Mac. Apple rejects Apple Silicon.

1. On the Intel Mac, run `python3 nac_export.py` (copy it from `src/scrumpy`). This creates `hardware.plist`
2. On the server:
   ```sh
   pip install '.[nac]'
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
See [config.example.json](config.example.json). All settings are optional.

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
| `public_ranges` | `[]` | For several public IPs, e.g. `["203.0.113.10-203.0.113.19"]`. Needs [DNS records](docs/install.md#several-public-ips) |
| `parents` | `[]` | Caches to download from before Apple, e.g. `["192.168.1.6:49558"]` |
| `parent_policy` | `round-robin` | Or `first-available`, `random`, `sticky-available`, `url-path-hash` |
| `nac_dir` | `~/.local/share/scrumpy/nac` | Or `SCRUMPY_NAC_DIR` |
| `allow_personal_caching` | `true` | Cache iCloud files |
| `allow_listed_hosts`, `allow_listed_domains` | Fetched from Apple | Replaces Apple's list |
| `deny_listed_hosts`, `deny_listed_domains` | `[]` | Overrides the allow list |
| `allow_all_hosts` | `false` | Testing only, this is an open proxy |
| `upstream_timeout` | `30` | Seconds |

The dashboard uses plain HTTP, so use a unique password.

See [Install](docs/install.md) for Docker, systemd and troubleshooting.

## Development
```sh
pip install -e '.[nac,dev]'
pytest
ruff check
```

## Licence
[MIT](LICENSE). Not affiliated with Apple. No Apple software is included, but `nac-setup` downloads a file from Apple which is subject to [Apple's licence](https://www.apple.com/legal/sla/docs/OSX1082.pdf). You are responsible for complying with it.
