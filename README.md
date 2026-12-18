# drydock

Sets up the Kubernetes cluster of a Sovereignite machine. Extracted from
[`github.com/sovereignite/sovereignite`](https://github.com/sovereignite/sovereignite).

`cmd/drydock` answers the `sovereignite.v1.Bootstrap` calls on
`/run/sovereignite/drydock.sock`; systemd listens on that socket and starts the
program on the first call. `StartBootstrap` gets the machine's ULA and its IPNS
name, starts one unit or program after the other in the systemd-nspawn machine
`kubernetes` and returns when each one finished. The first error ends it and names
its step.

| Step | What runs in the machine |
| --- | --- |
| `addresses` | `cluster-addresses.service` |
| `kubeadm` | `kubeadm-init.service` |
| `cni` | `cilium-install.service` |
| `gateway-api` | `gateway-api-install.service` |
| `mesh-ca` | `sovereignite-drydock mesh-ca` |
| `istio` | `istio-install.service` |
| `network-dns` | `network-dns-install.service` |
| `ipfs` | `ipfs-install.service` |
| `wireguard` | `wireguard-install.service` |

It runs at every boot, and a call after an interruption finishes the job:

- When only drydock stopped, the unit went on in the machine. Starting it again
  joins its start job or finds it done. Only `mesh-ca` ends with drydock and starts
  again.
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

`CLUSTER_TRUST_DOMAIN` is the trust domain of the Istio mesh: the IPNS name.

Before the first unit, drydock gives these variables to the systemd of the machine
(`systemctl --machine=kubernetes set-environment`), which passes them to every
unit it starts. They are gone when the machine stops, and the next call gives them
again. `cluster-addresses.service` runs on every call and fails if a cluster with
other addresses is there; then nothing is changed.

## The CA of the mesh

`sovereignite-drydock mesh-ca` makes the private key in the machine and writes a
certificate request to its standard output. drydock has admiralty sign it
(`IssueMeshCA`) and sends the certificates back on the program's standard input.
The program stores both in the Secret `istio-system/cacerts`, from which istiod
reads them.

Before it asks, the program writes the key into the Secret
`istio-system/mesh-ca-key`, and it deletes that Secret once `cacerts` is written. A
run that failed in between is followed by one with the same key, and admiralty
returns the certificate it has for that key without a new signature. The key is
nowhere but in these two Secrets.

Every `StartBootstrap` call runs it. It makes a new key and asks for a new
certificate when two thirds of the life of the old one have passed, and otherwise
does nothing. istiod takes the new CA without a restart. `root-cert.pem` keeps an
older device root CA until that ends, so running workloads and new ones accept
each other, and their connections stay open. For a list of root CAs that changes,
istiod needs `ISTIO_MULTIROOT_MESH=true`.

After a restart of the host, admiralty cannot sign until the user has entered the
PIN, and drydock does not start before: its service starts after
`sovereignite-armory.service`. The cluster comes back after the PIN. If the key
hardware is locked when the renewal is due, the mesh goes on with its CA,
`GetStatus` says that the renewal waits for the PIN, and the next `StartBootstrap`
call tries again. Only a cluster whose mesh has no CA yet returns admiralty's error,
with armory's reason.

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
on their sockets, and its service starts after them and after
`sovereignite-armory.service`. The service starts the Kubernetes machine
(`systemd-nspawn@kubernetes.service`), which nothing else starts. The machine needs
the same program for the step `mesh-ca`.

## License

GPL-2.0-only. See [LICENSE.md](LICENSE.md).
