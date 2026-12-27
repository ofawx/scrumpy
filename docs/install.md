# Install
Clients need access to port 49558. The server needs outbound internet access. No port forwarding is required.

## Docker
```sh
cp config.example.json config.json
SCRUMPY_PASSWORD=something docker compose up -d
```

This uses `ghcr.io/ofawx/scrumpy:latest`, built from `main` for amd64 and arm64. Each build has a [release](https://github.com/ofawx/scrumpy/releases) and its own tag, e.g. `0.1.7`. `0.1` and `0` follow the latest build in that series. Builds are also tagged with their commit, e.g. `sha-86016f3`. To update:

```sh
docker compose pull
SCRUMPY_PASSWORD=something docker compose up -d
```

To build it yourself, run `docker compose build` before `up`.

To register with Apple, set `register` to `true` and `addresses` to the Docker host's address in `config.json`, then run this before `up`:

```sh
docker compose run --rm -T scrumpy nac-setup - < hardware.plist
docker compose run --rm scrumpy check
```

The cache and identity are stored in the `scrumpy-data` volume.

If clients reach the container through NAT, `refuse_other_networks` sees the Docker gateway's address instead of theirs. Use host networking with it.

## systemd
Run these from a clone of the repo, which has the config and service files.

```sh
sudo python3 -m venv /opt/scrumpy
sudo /opt/scrumpy/bin/pip install 'scrumpy[nac]'
sudo ln -s /opt/scrumpy/bin/scrumpy /usr/local/bin/scrumpy
sudo useradd --system --home-dir /var/lib/scrumpy --shell /usr/sbin/nologin scrumpy
sudo install -d -o scrumpy -g scrumpy /var/lib/scrumpy
sudo install -D -m 640 -g scrumpy config.example.json /etc/scrumpy/config.json
sudo install -m 644 contrib/scrumpy.service /etc/systemd/system/
```

Edit `/etc/scrumpy/config.json`. To register with Apple:

```sh
sudo -u scrumpy env SCRUMPY_NAC_DIR=/var/lib/scrumpy/nac scrumpy nac-setup - < hardware.plist
```

Start it:

```sh
sudo systemctl enable --now scrumpy
```

To update:

```sh
sudo /opt/scrumpy/bin/pip install --upgrade 'scrumpy[nac]'
sudo systemctl restart scrumpy
```

## Several public IPs
Set `public_ranges` to all of them, then print the DNS records:

```sh
scrumpy -c config.json dns
```

Add these to your internal DNS, in the clients' default search domain.

## Several caches
Registered caches in `addresses` and `networks` find each other through Apple. Each one checks the others before downloading, no config is needed.

Use `parents` to download through a specific cache, e.g. one at another site. A Mac used as a parent needs a fixed port. If no parent is available, files come from Apple. The same happens if a parent takes over 10 minutes to download a file.

iCloud files are never shared between caches.

## Troubleshooting
| Problem | Fix |
| --- | --- |
| `SIGNATURE_VERIFICATION_FAILURE` | Use an identity from an Intel Mac |
| Registered, but clients don't use it | Check `addresses` is reachable, and add other client subnets to `networks`. Clients must share the server's public IP |
| 403 on downloads | Host isn't in Apple's list. Check the log for errors fetching it |
| 403 on the dashboard | Set a password, or use `localhost` |
| 401 on the dashboard | Any username works with the password |

On a Mac, `AssetCacheLocatorUtil` lists the caches it can find. Run `scrumpy -v` for debug logs.
