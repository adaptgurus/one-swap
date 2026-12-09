# VMware warm (delta) import: source-off cutover contract

`--delta --delta-prepare` copies the base disks while the source VM keeps
running (a OneSwap-owned snapshot captures subsequent writes).
`--delta --delta-commit` is the cutover. It is **not** live migration: the
source is shut down before the final delta is read.

## Cutover sequence (`ESXi::VirtualMachine#live2kvm_commit`)

1. Read the source power state; an unreadable state refuses cutover.
2. Require running VMware Tools. Without them the cutover is refused: there
   is **no hard `power.off` fallback** (previously `shutdown_vm` defaulted to
   `power.off`, a hard power-off).
3. Disable ESXi autostart for the source so a host restart cannot power it
   back on after the target exists (no dual running).
4. Request a graceful guest shutdown (`vim-cmd vmsvc/power.shutdown`).
5. Poll until the VM reports `Powered off` (timeout
   `ONESWAP_GRACEFUL_SHUTDOWN_TIMEOUT`, default 900 s). On timeout the commit
   fails without forcing power-off and **never restarts the source**; the
   operation requires explicit operator reconciliation.
6. Re-check `Powered off`, then transfer/apply the final snapshot delta,
   run `virt-v2v-in-place`, and import.

The appliance (`appliance/oneswapd.py`) reports a VMware `delta_commit` as
`SUCCEEDED` only after an independent read-only `--inventory-json` proves the
source is `poweredOff`; otherwise the operation is `UNKNOWN` (parity with the
Hyper-V `verify_source_off` guard).

## Inventory security/shape contract

`--inventory-json` (VMware) and `oneswap-hyperv --inventory` additionally emit
`firmware`, `secure_boot`, `secure_boot_template` (Hyper-V), `vtpm`,
`shielded` (Hyper-V), `encrypted`, `snapshot_count` (excluding OneSwap-owned
staged snapshots), `passthrough_devices` (PCI passthrough/SR-IOV/physical RDM;
Hyper-V DDA/GPU-P/vFC), `processor_count`, `memory_bytes`/
`memory_startup_bytes`, `disks[]` and `nics[]` (MAC, network/switch, VLAN).
Values that cannot be determined are omitted so the consumer (LayerSentry)
treats them as UNKNOWN and fails closed. The appliance passes only well-typed
values through.

Source-level only; live vCenter/ESXi/Hyper-V qualification is required.
