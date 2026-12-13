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
| `kubeadm` | `kubeadm-init.service` |
| `cni` | `cniUnit` in `cluster.go` |
| `gateway-api` | `gateway-api-install.service` |
| `istio` | `istio-install.service` |

It runs at every boot, and a call after an interruption finishes the job:

- When only drydock stopped, the unit went on in the machine. Starting it again
  joins its start job or finds it done.
- When the machine stopped, drydock starts the kubelet and, while the kubelet
  keeps running, waits for the kube-apiserver. `kubeadm-init.service` then asks the
  kube-apiserver whether `kubeadm init` has finished, and runs it if not. The other
  units apply their manifests again.

drydock keeps no record of its own: systemd and the kube-apiserver know how far
the setup is.

The ULA is not applied yet: the cluster uses the addresses the operating system
configures, and drydock logs that. What is missing is written at
`logULANotApplied` in `cluster.go`.

`GetStatus` returns the state of the last `StartBootstrap` call, from memory.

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

- `kubernetes/sovereignite.io/bootstrap/` — kustomize manifests (DaemonSet,
  namespace, service account).
- `.ko.yaml` — ko build entry (`main: ./cmd/bootstrap`, static, `CGO_ENABLED=0`).
- `os/systemd/sovereignite-drydock.{socket,service}` — systemd units.

## License

GPL-2.0-only. See [LICENSE.md](LICENSE.md).
