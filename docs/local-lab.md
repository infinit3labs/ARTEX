# Local traffic lab

Use this lab to practise importing, filtering and inspecting HTTP traffic in ARTEX.
It serves a tiny catalogue with synthetic data, checks its own responses and shuts
down. No account, model, Docker daemon or external target is required to make a capture.
The generator runs independently of ARTEX. It does not start tasks or change your
existing Compose stack, task scopes, certificates or settings.

## Generate a capture

From the repository root, with Python 3.9 or newer, run the following in a shell.
The temporary directory keeps the output outside the checkout.

```sh
lab_dir=$(mktemp -d) &&
  python3 -IB deploy/local-lab/lab.py capture > "$lab_dir/catalogue.har" &&
  echo "$lab_dir/catalogue.har"
```

Open **Traffic → Import HAR** in a local ARTEX instance and select the printed file.
Use a disposable ARTEX store if you want to discard the records afterwards.
Expect **4 imported, 0 failed** for a new capture. Importing the same file again
should skip all four. Generating another file creates fresh timestamps and may
use a different port.

| Request | Status | What to check in Traffic |
|---|---|---|
| `GET /` | 200 | JSON content type and cache policy |
| `GET /items` | 200 | One catalogue entry |
| `GET /empty` | 200 | An empty list still represents success |
| `GET /missing` | 404 | Filter by status and inspect the error response |

The listener is already closed when the file is written. Treat the URLs as
historical evidence. Another process could later use the same port. Do not replay
them. Deleting the file leaves any imported rows in the [Traffic store](traffic-har.md).

## Browse the fixture locally

```sh
python3 -IB deploy/local-lab/lab.py serve --seconds 120
```

Open the exact printed URL in a browser on this machine. Try the paths above.
Press **Ctrl+C** to stop early. The server also starts shutdown at the time
limit. An active request may delay shutdown. This mode does not record browser traffic.

| Setting | Default | Allowed values |
|---|---|---|
| `--port` | 0, assigned by the OS | 0 or 1024–65535 |
| `--seconds` | 300 | 1–900 |
| Address | `127.0.0.1` | Fixed to IPv4 loopback |

Only the three catalogue paths serve data. The server has no file browser, upload
handler, database or outbound fetch feature. Other local processes can reach the
listener. Do not forward the port, use a shared host or supply credentials.
Capture uses a fresh listener of its own and ignores HTTP proxy settings.

## Optional isolated container

With a trusted local Docker engine and Compose v2 or later, run the same capture
inside a disposable container. Check the active Docker context first. The pull
needs registry access and uses a moving Python image tag. For reproducible
deployments, use a reviewed image digest in [compose.yaml](../deploy/local-lab/compose.yaml).

```sh
docker context show
docker compose -f deploy/local-lab/compose.yaml config --quiet
docker compose -f deploy/local-lab/compose.yaml pull fixture
lab_dir=$(mktemp -d) &&
  docker compose -f deploy/local-lab/compose.yaml run --rm -T --pull never fixture > "$lab_dir/catalogue.har" &&
  echo "$lab_dir/catalogue.har"
```

The [none network driver](https://docs.docker.com/engine/network/drivers/none/)
leaves only container loopback. The container runs as a non-root user, drops all
capabilities, mounts only the fixture script read-only and publishes no ports.
The command removes its container on exit. The downloaded image stays cached.
Keep this Compose file separate from the main stack. It has no need for a Docker
socket, ARTEX secrets or a connection to worker networks.

## Choosing test resources

| Resource | Appropriate use |
|---|---|
| Included catalogue | Local HTTP behaviour and ARTEX Traffic import. No intentionally vulnerable services. |
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop#demo) | Explore web application training on your own disposable instance. The public demo explicitly prohibits hacking. |
| [OWASP WebGoat](https://owasp.org/www-project-webgoat/) | Guided lessons on Java application security in an isolated environment. |
| [OWASP crAPI](https://owasp.org/www-project-crapi/) | Study API and microservice behaviour with a disposable sample application. |
| Your own staging replica | Compare expected responses across builds using synthetic records and disabled external integrations. |

The links identify learning materials. They grant no permission to test project
websites or shared demos. For hosted ranges, check the current rules for the
assigned instance, permitted automation, traffic limits, time window and data
handling. If autonomous tools are not expressly allowed, leave ARTEX disconnected.
For isolated exercises, use a sanitised HAR from your own session. Review headers,
cookies, query strings and bodies for secrets before importing.

ARTEX [blocks worker loopback](SANDBOX.md) and [scope grants](network-access.md)
can include all ports and subdomains. Keep these protections intact. This lab
does not provide a live agent target or contain an ARTEX deployment. For
separate training environments, isolate both the application and runner from
production, home networks, cloud credentials and VPN routes. Enforce outbound
restrictions outside the guest, use snapshots and discard the environment afterwards.
The [main runner](../docker-compose.yml) has Docker socket access. Keep it off
hosts with unrelated workloads. Review [model data retention](llm-data-retention.md)
before sharing any traffic with a model.

## Verify changes

```sh
python3 -IB deploy/local-lab/test_lab.py -v
go test -v ./deploy/local-lab
```

The Python tests exercise loopback binding, input limits, rejected requests,
expected status codes and shutdown. The Go test imports a fresh capture twice
into a temporary ARTEX traffic store. Check that it ran, as it skips without Python.
