# D-HotStuff Artifact

This directory contains the source code of a localhost research prototype for
**D-HotStuff**. The artifact is intended to support inspection of the protocol
logic and reproduction of the D-HotStuff-specific experiments described in the
paper.

## Covered Components

The artifact covers the D-HotStuff mechanisms discussed in the paper:

1. The optimistic agreement path of D-HotStuff.
2. The timeout/new-view optimization based on the double-key aggregation-signature design.
3. A certificate-based parallel broadcast layer, where each block carries the corresponding `cert_cv`.
4. Explicit direct one-chain state rules for voting, locking, and determining blocks.

## Scope

This implementation is a research prototype intended for local evaluation and
small-scale experiments. It is provided to support evaluation of the
D-HotStuff-specific design and measurements reported in the paper. The artifact
does not include baseline implementations of other protocols.

## Build

Open this artifact directory in a terminal.

### Windows

```powershell
go build -o d-hotstuff.exe
```

### Linux

```bash
go build -o d-hotstuff
```

## Run Modes

### 1. `agreement`

Runs the optimistic D-HotStuff agreement path and outputs the total time after
the configured number of views.

Example:

```powershell
.\d-hotstuff.exe -mode agreement -nodes 4 -views 100 -payload-bytes 0 -batch-size 400 -base-port 6000
```

### 2. `timeout-opt`

Runs the D-HotStuff timeout/new-view validation path and outputs the latency of
constructing and verifying the timeout evidence in the pessimistic case.

Example:

```powershell
.\d-hotstuff.exe -mode timeout-opt -nodes 4 -timeout-view 50 -timeout-skew 1 -payload-bytes 256 -batch-size 400 -base-port 7000
```

## Parameters

- `-mode`: `agreement` or `timeout-opt`
- `-nodes`: number of simulated replicas
- `-views`: number of optimistic-case views
- `-payload-bytes`: payload size before batching, typically `0` or `256`
- `-batch-size`: number of payloads per batch
- `-timeout-view`: timeout trigger view in `timeout-opt` mode
- `-timeout-skew`: number of replicas that report one lower QC height in `timeout-opt` mode
- `-base-port`: starting localhost port for simulated replicas

## Reproducibility Notes

- The artifact uses localhost networking and is intended for controlled local experiments.
- Large node counts significantly increase runtime and socket pressure.
- Small and medium scales are recommended for routine testing.
- The timeout/new-view path is implemented as an experiment-oriented validation path for the D-HotStuff pessimistic-case mechanism.

## File Overview

- `main.go`: experiment entry point and node initialization
- `bft.go`: main agreement-path logic
- `timeout.go`: timeout/new-view optimization logic
- `broadcast_layer.go`: certificate-based parallel broadcast layer
- `state_rules.go`: explicit direct one-chain voting, locking, and determining rules
- `config.go`: experiment parameters
- `cmd.go`: message structures and command tags
