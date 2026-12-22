# Deploying BlackArc to a cloud box

## 1. Copy the project + the skills arsenal
BlackArc is `core/ server/ web/`. The 44-skill **arsenal is separate** (it lives at `/home/ram/skills`
locally). Copy BOTH to the server, e.g.:

```bash
rsync -a --exclude data --exclude 'web/node_modules' --exclude '.venv' ./blackarc/  user@host:~/blackarc/
rsync -a /home/ram/skills/  user@host:~/blackarc/skills/       # put the arsenal next to the repo
```
(Excluding `data/` means a fresh database on the box — recommended; the local DB carries only a sandbox key.)

## 2. Run the setup script (once)
On the cloud box:
```bash
cd ~/blackarc
bash deploy/cloud-setup.sh
```
It installs a Python 3.14 venv via `uv`, installs core+server, builds the web app with pnpm, inits the DB,
and writes `run-cloud.sh`. Node 20+ must already be present (install via nvm if not).

Useful variables:
```bash
# expose directly on an IP (less safe) instead of same-origin proxy:
PUBLIC_API=http://YOUR_IP:8717 bash deploy/cloud-setup.sh
# install as systemd services:
WITH_SYSTEMD=1 bash deploy/cloud-setup.sh
# add an nginx same-origin reverse proxy (then rebuild with PUBLIC_API='' ):
WITH_NGINX=1 DOMAIN=blackarc.example.com bash deploy/cloud-setup.sh
```

## 3. Start + add your key
```bash
./run-cloud.sh         # or: systemctl status blackarc-web  (if WITH_SYSTEMD=1)
```
Open the web app → **Models** → add your real provider + API key (the box has no working key yet).

## Security (important)
BlackArc has **no login**, and agents run shell/file/code tools + outbound requests on the box with your key.
Keep it bound to `127.0.0.1` (the default) and reach it via an **SSH tunnel**:
```bash
ssh -L 3717:127.0.0.1:3717 user@host    # then open http://localhost:3717
```
…or front it with **nginx + basic auth + TLS**. Never expose it unprotected on a public IP.
