# RO-DEV-032C5 — Integration acceptance

Status: PENDING CI and virtual OpenWrt acceptance. NO-GO for RO-DEV-032D.

Accepted C4 base: `3ec6bef3e822abf42e785c60b34ab8b9b295e744` (7 workflows, 14 jobs, BusyBox and six Docker matrix combinations passed).

## Reconciled changes

- Retain the accepted agent timeout wrapper and the original flock regression and non-root fixture checks.
- Add a direct child FD 4–9 absence check, timeout failure and subsequent lock acquisition regression.
- Add an integration test using a file-backed SQLite database, fresh connections per HUB handler invocation, actual worker shell functions, initial heartbeat, durable claim and terminal ACK response-loss injection, signed trial receipt and replay without duplicate activation.
- Run the neighboring isolated agent disk transaction and boot trial tests explicitly in WSS CI. Their worker-handshake failure in the development sandbox was reported reproducible on its old HEAD; this is not yet a diagnosis on the accepted C4 base.

## Evidence boundaries

The checkpoint test harness substitutes HTTP delivery, Xray/procd execution and reverse LuCI/SSH evidence. The test does not establish real network connectivity or actual Xray cutover. It does exercise the HUB handler/SQLite and shell worker delivery boundary. CI must pass on the reconciled snapshot, including POSIX and BusyBox suites and Docker integration. The full virtual OpenWrt scenario remains open: real prepare/validate/activate, commit and rollback, actual procd, reverse LuCI/SSH, restart and reboot recovery, resource measurement, and comparison of HUB/LuCI/CLI. Physical hardware and production deployment require separate approval.
