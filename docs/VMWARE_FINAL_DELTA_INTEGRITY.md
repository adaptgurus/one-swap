# VMware final delta integrity (source only)

This increment requires remote SHA-256 support and canonical shell-safe ESXi
datastore and local staging paths for the final delta. Older prepared states
without the source VM ID require explicit reconciliation and a new preparation;
unsupported path names are refused rather than passed to legacy shell strings.

After confirmed graceful source shutdown, the current snapshot mapping must
match the prepared inventory. Each descriptor and extent is copied into a
temporary local file and verified against stable source size and SHA-256 before
publication. All file receipts and exact parent/extent bindings are checked
before any raw base is modified. A durable exclusive manifest marks the
irreversible apply boundary; uncertain or partial apply cannot be automatically
replayed or cleaned up. Source power state is checked throughout the apply and
before converted disk publication. A failed verification retains prepared state.

Regression source covers matching and corrupted copies, changed source data,
source power state, canonical paths and ambiguous apply marker refusal. No test,
build, conversion or live migration has been run for this increment.

This does not provide a mid-copy or mid-apply resume protocol, source-side
physical fencing, full baseline-transfer checksum verification, or independent
guest/application data-integrity proof. Live ESXi SHA-256 availability, sparse
extent behavior, descriptor format and performance require qualification. The cutover now requires the ESXi autostart disable command to succeed even on an already-off retry; this is not independent source fencing. Warm prepare requires guest tools and a requested quiesced snapshot, without a silent crash-consistent fallback. Failed or empty descriptor reads are not authoritative. Checkpoint replacement is atomic and fsynced; failed post-apply snapshot/VMX verification retains the apply marker and converted disks for reconciliation.
