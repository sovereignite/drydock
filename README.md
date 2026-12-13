# drydock

Sets up the Kubernetes cluster of a Sovereignite machine. Extracted from
[`github.com/sovereignite/sovereignite`](https://github.com/sovereignite/sovereignite).

`cmd/drydock` answers the `sovereignite.v1.Bootstrap` calls on
`/run/sovereignite/drydock.sock`; systemd listens on that socket and starts the
program on the first call. `StartBootstrap` gets the machine's ULA, starts one
unit after the other in the systemd-nspawn machine `kubernetes` and returns when
each one finished. The first error ends it and names its step.

| Step | Unit in the machine |
| --- | --- |
| `addresses` | `cluster-addresses.service` |
| `kubeadm` | `kubeadm-init.service` |
| `cni` | `cilium-install.service` |
| `gateway-api` | `gateway-api-install.service` |
| `istio` | `istio-install.service` |

It runs at every boot, and a call after an interruption finishes the job:

- When only drydock stopped, the unit went on in the machine. Starting it again
  joins its start job or finds it done.
- When the machine stopped, every unit runs again. `kubeadm-init.service` runs
  what `kubeadm init` has not done yet. Once kubeadm has configured the kubelet,
  the unit first waits for the kube-apiserver; after 4 minutes without an answer
  it fails and changes nothing. The other units apply their manifests again.

drydock keeps no record of its own: systemd and the kube-apiserver know how far
the setup is.

All addresses of the cluster are in the ULA, a /48 that belongs to this machine
alone. For `fd18:4f1c:14d::/48`:

| Variable | Value |
| --- | --- |
| `CLUSTER_NODE_ADDRESS` | `fd18:4f1c:14d::1` |
| `CLUSTER_POD_RANGE` | `fd18:4f1c:14d:100::/56` |
| `CLUSTER_SERVICE_RANGE` | `fd18:4f1c:14d:200::/112` |

Before the first unit, drydock gives them to the systemd of the machine
(`systemctl --machine=kubernetes set-environment`), which passes them to every
unit it starts. They are gone when the machine stops, and the next call gives them
again. `cluster-addresses.service` runs on every call and fails if a cluster with
other addresses is there; then nothing is changed.

## Status

`GetStatus` returns every step with its state, and why it failed, from memory. The
user's application asks for it on drydock's own TCP port, which `OpenPort` opens
(`network/` in signal); no other call is answered there.

The only direct dependencies outside the standard library are gRPC, protobuf and the sibling
[`github.com/sovereignite/signal`](https://github.com/sovereignite/signal) module
(the shared protobuf/gRPC contract), resolved via a local `replace` directive
until it is published.

## Build & test

```sh
go build ./...
go test ./...
```

## Deploy

drydock runs on the host, with the systemd units
`os/systemd/sovereignite-drydock.{socket,service}`. It calls admiralty and armory
on their sockets.

## License

GPL-2.0-only. See [LICENSE.md](LICENSE.md).
