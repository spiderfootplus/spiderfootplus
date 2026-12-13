# Deploying to a server or the cloud

`spiderfootplus serve` is the web UI and the REST API on one port. This page
is about running it where a team can reach it: a machine of your own with
Docker, or a hosting platform (Railway, Render, Fly.io, or any other that
runs a container).

The Docker image `ghcr.io/spiderfootplus/spiderfootplus` starts the server
when it is given no command, so there is little to set up beyond where the
data goes. This needs a release newer than 0.14.0; before that the image only
ran commands.

To keep scan results online without running a server at all, see
[Spiderfootplus Cloud](cloud.md) instead.

## What every deployment has in common

| | |
| --- | --- |
| Image | `ghcr.io/spiderfootplus/spiderfootplus:latest`, or a version tag to stay on one release. `:legacy` adds Python and the [legacy modules](legacy-modules.md). |
| Port | The one in `PORT` where the platform sets it, else 5001, on every interface. |
| Health check | `GET /healthz` answers `200` with `ok`. It takes no token and says nothing about the server. |
| Data | Everything is under `/data`. Mount a volume there. |
| Sign-in | A token: made on first start and printed in the log, or the one you put in `SPIDERFOOTPLUS_API_TOKEN`. |
| HTTPS | From the platform or the proxy in front. The server itself speaks plain HTTP. |
| Instances | One, running all the time. |
| Size | 1 CPU and 512 MB of memory are enough to start; give large or parallel scans 2 GB. |

### Data: a volume, or PostgreSQL

With a volume at `/data` the server keeps there:

- `spiderfootplus.db`, the scans, monitors and named tokens;
- `config/`, the encrypted key store: the API keys you add on the Settings
  page and the sign-in token.

Instead of the file, scans can go to a PostgreSQL server: set
`SPIDERFOOTPLUS_DATABASE` to its `postgres://` URL (see
[Configuration](../reference/configuration.md#postgresql)). A deployment with
PostgreSQL and no volume keeps no key store between restarts, so give it the
sign-in token in `SPIDERFOOTPLUS_API_TOKEN` and each API key as
`SPIDERFOOTPLUS_API_KEY_<MODULE>`, for example `SPIDERFOOTPLUS_API_KEY_SHODAN`.

### Signing in

A server that other machines can reach always asks for a token; `--no-auth`
is refused there.

- **A token made for you.** With a volume and nothing else set, the first
  start makes a token and keeps it in the volume. Every start prints a
  sign-in link with it in the log. Open the link once and the browser stays
  signed in. Anyone who can read the log can sign in, so on a platform
  whose logs others see, use a token of your own.
- **A token of your own.** Put a long random value in
  `SPIDERFOOTPLUS_API_TOKEN` (`openssl rand -hex 32` makes one), as a secret
  where the platform has them. The server does not write it to its log. Open
  the server's address; it takes you to **Settings → Server token**, where
  you paste it.

That token can do everything, including making other tokens. For everyone
else, make a named token on the Settings page and give it a role: read-only
(the default), operator (can also run scans) or full access.

### One instance, always on

Scans and monitors run inside the server. A platform that puts the service to
sleep when no request comes in, scales it to zero, or only gives it CPU while
a request is being served stops them in the middle. Turn that off, and run
exactly one instance: two would each run every monitor.

When the platform stops the server (a new deploy, a restart) it stops its
running scans first and stores what they found; `spiderfootplus resume`
continues one. That can take up to 45 seconds, so allow a minute before the
container is killed. The files in this repository already do.

### Where the scans come from

Scans leave from the server's address, not yours. Every profile except
`passive` sends requests to the target itself, and many hosting providers
restrict port scanning from their networks. Check your provider's rules as
well as your authorization for the target, or keep a hosted server to the
`passive` profile. `SPIDERFOOTPLUS_PROXY` sends the traffic through a proxy.

## Docker Compose, on a machine of your own

One file, [`compose.yaml`](https://github.com/spiderfootplus/spiderfootplus/blob/main/compose.yaml):

```sh
curl -fsSLO https://raw.githubusercontent.com/spiderfootplus/spiderfootplus/main/compose.yaml
docker compose up -d
docker compose logs spiderfootplus     # the sign-in link
```

It listens on `127.0.0.1:5001`, that machine only. To use it from your own
computer without opening it to anyone, forward the port over SSH and open the
sign-in link as printed:

```sh
ssh -L 5001:127.0.0.1:5001 you@server
```

To open it to a team, point a domain name at the machine, let ports 80 and
443 through, and start it with the `https` profile. Caddy gets a certificate
for the name and renews it:

```sh
echo SPIDERFOOTPLUS_DOMAIN=scans.example.com >> .env
docker compose --profile https up -d
```

The same `.env` file takes `SPIDERFOOTPLUS_API_TOKEN`,
`SPIDERFOOTPLUS_DATABASE`, `SPIDERFOOTPLUS_KEYS_PASSPHRASE` and
`SPIDERFOOTPLUS_RETENTION_DAYS`.

- **Upgrade:** `docker compose pull && docker compose up -d`.
- **Back up:** the `data` volume holds everything. Stop the server
  (`docker compose stop`), copy the volume, start it again.

Without Compose, the same server is one command:

```sh
docker run -d --name spiderfootplus --restart unless-stopped \
  -p 127.0.0.1:5001:5001 -v spiderfootplus:/data \
  ghcr.io/spiderfootplus/spiderfootplus
docker logs spiderfootplus
```

## Railway

1. In a project, add a service from the Docker image
   `ghcr.io/spiderfootplus/spiderfootplus:latest`.
2. Attach a volume to the service, mounted at `/data`.
3. Add the variable `PORT=5001`, and generate a public domain for the service
   on port 5001.
4. Set the service's health check path to `/healthz`.
5. Open the deploy log for the sign-in link.

Leave Serverless (app sleeping) off. Railway's volumes belong to root, so the
server runs as root inside its container there; that is expected (see
[The user it runs as](#the-user-it-runs-as)).

To keep the scans in Railway's PostgreSQL instead, add a Postgres service and
set `SPIDERFOOTPLUS_DATABASE` to `${{Postgres.DATABASE_URL}}`.

Deploying this repository or a fork of it works too: Railway builds the
`Dockerfile` (a few minutes) and takes the health check, restart policy and
shutdown time from
[`railway.json`](https://github.com/spiderfootplus/spiderfootplus/blob/main/railway.json).
The volume and the domain are still yours to add.

## Render

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/spiderfootplus/spiderfootplus)

The button reads
[`render.yaml`](https://github.com/spiderfootplus/spiderfootplus/blob/main/render.yaml)
and makes one web service from the released image, with a 1 GB disk at
`/data` and a generated `SPIDERFOOTPLUS_API_TOKEN`. To sign in, copy that
value from the service's Environment page, open the service's
`onrender.com` address and paste it under **Settings → Server token**.

The service uses Render's smallest paid instance. The free one cannot have a
disk, and it is put to sleep after 15 minutes without a request, which stops
scans and monitors.

A service made from an image is not redeployed when a new release comes out:
use **Manual Deploy** to move to it.

## Fly.io

One file, [`fly.toml`](https://github.com/spiderfootplus/spiderfootplus/blob/main/fly.toml),
in a folder of its own:

```sh
mkdir spiderfootplus && cd spiderfootplus
curl -fsSLO https://raw.githubusercontent.com/spiderfootplus/spiderfootplus/main/fly.toml
fly launch --copy-config --ha=false --name <a-name-of-yours>
fly logs                               # the sign-in link
```

That makes one Machine with 512 MB of memory and a 1 GB volume at `/data`,
served over HTTPS at `https://<a-name-of-yours>.fly.dev`, with the health
check on and automatic stopping off. `--ha=false` matters: a second Machine
would get a volume, and so scans, of its own.

To use a token of your own:

```sh
fly secrets set SPIDERFOOTPLUS_API_TOKEN="$(openssl rand -hex 32)"
```

`fly deploy` moves the app to the newest release of the image.

## Any other platform

Anything that runs a container works: Kubernetes, Google Cloud Run, AWS ECS,
Azure Container Apps and the rest. Give it:

- the image, with no command;
- the container port: 5001, or whatever the platform puts in `PORT`;
- an HTTP health check on `/healthz`;
- a persistent volume at `/data`, or `SPIDERFOOTPLUS_DATABASE` with a
  `postgres://` URL;
- `SPIDERFOOTPLUS_API_TOKEN` as a secret, unless a volume keeps the generated
  one;
- `SPIDERFOOTPLUS_PUBLIC_URL` with the address people open, such as
  `https://scans.example.com`. It goes in the sign-in link and in the links
  that monitor alerts carry. On Railway, Render and Fly.io the server reads
  it from the platform;
- one instance, never scaled to zero, with CPU all the time and a minute to
  shut down.

On Kubernetes, run it as the unprivileged user from the start, and replace
the pod rather than roll it, since the volume can be attached to one pod at a
time:

```yaml
spec:
  strategy:
    type: Recreate
  template:
    spec:
      terminationGracePeriodSeconds: 60
      securityContext:
        runAsUser: 10001
        runAsGroup: 10001
        fsGroup: 10001
```

## Once it is up

- **From the CLI.** Every command that reads or starts scans works against
  the server: `spiderfootplus --server https://scans.example.com --token …
  scans`, or set `SPIDERFOOTPLUS_SERVER` and `SPIDERFOOTPLUS_TOKEN`. See
  [Against a server](../cli/conventions.md#against-a-server).
- **From code.** The [Python and TypeScript SDKs](sdks.md) take the same
  address and token.
- **API keys.** Add them on the Settings page; they go into the encrypted key
  store in `/data/config` and apply to the next scan. With
  `SPIDERFOOTPLUS_KEYS_PASSPHRASE` set, the store is encrypted under that
  passphrase instead of a key file beside it.
- **Old scans.** `SPIDERFOOTPLUS_RETENTION_DAYS=90` deletes scans older than
  90 days, always keeping the newest scan of each target.

## The user it runs as

The image has an unprivileged user, `spider` (uid 10001), and its `/data`
belongs to that user. The container starts as root only to look at who owns
`/data`, and then runs Spiderfootplus as that owner:

- nothing mounted, or a volume Docker made: `spider`;
- a folder mounted from the host: the user who owns it there, so the files it
  writes are yours;
- a volume that belongs to root, which is what most hosting platforms
  attach: root.

It never changes who owns a file. To never start as root, start the container
as the user yourself (`docker run --user 10001:10001`, or `runAsUser` on
Kubernetes) and make sure that user can write to the volume.

## Settings a deployment uses

| Variable | Sets |
| --- | --- |
| `PORT` | the port to listen on, where the platform chooses it |
| `SPIDERFOOTPLUS_BIND` | the address to listen on; the image sets `0.0.0.0` |
| `SPIDERFOOTPLUS_PUBLIC_URL` | the address people open the web UI at |
| `SPIDERFOOTPLUS_API_TOKEN` | the sign-in token |
| `SPIDERFOOTPLUS_DATABASE` | a `postgres://` URL instead of the file in `/data` |
| `SPIDERFOOTPLUS_API_KEY_<MODULE>` | a data source's API key |
| `SPIDERFOOTPLUS_KEYS_PASSPHRASE` | a passphrase for the key store |
| `SPIDERFOOTPLUS_RETENTION_DAYS` | days to keep a scan; 0 keeps everything |
| `SPIDERFOOTPLUS_PROXY` | a proxy for the scans' traffic |

A variable set to nothing is treated as not set. The rest are in
[Configuration](../reference/configuration.md#environment-variables).
