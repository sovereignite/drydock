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

It runs at every boot. Before the first step drydock starts the kubelet; if the
kubelet runs, there is a cluster, and drydock waits for its kube-apiserver.
`kubeadm-init.service` runs `kubeadm init` only when no kube-apiserver answers.

After the last step drydock asks the cluster for its node, pod and Service
addresses and returns an error unless they are in the machine's ULA. What is
missing for that is written at `checkAddresses` in `cluster.go`.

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
