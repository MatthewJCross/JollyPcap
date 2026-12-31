# Driver design and ABI

This describes the native v0.6 driver interface and ABI v4 used by the v0.8.2 source package (driver package 0.6.0.1). The current changes are internal warning cleanup only. The driver is a prototype for isolated VM testing, not a production EtherCAT master.

## Transmission limits (unchanged from v0.6)

The driver constructs the fixed EtherCAT broadcast read of the AL Status register exactly as before. It also accepts one experimental Ethernet II frame with a caller-supplied destination, EtherType and 1–1,500 payload bytes. The general construction path is deliberately limited to the local experimental EtherTypes `0x88B5` and `0x88B6` in this release. The source MAC is taken from the selected adapter, not supplied by the caller. A destination must be unicast or all-ones Ethernet broadcast (no other multicast). Length is 60–1,514 bytes excluding FCS; short frames receive zero padding. No VLAN-tagged, IPv4/ARP, EtherCAT write or other arbitrary protocol frames are admitted by this new IOCTL.

The isolated-test acknowledgement is required in the request and in the console/Studio. It is an explicit user declaration, not proof that the network is isolated. **Use a disposable VM and a dedicated host-only virtual segment, not bridged to an industrial or physical production network.**

The existing elevated single-owner device ACL remains unchanged. The same NDIS buffer, lifetime, completion counters and admission gate are shared by both sends: an active capture on the same running adapter, matching EtherType (or all-types), one outstanding send and at least a second between admitted sends per instance. There is no automatic retry, packet replay or periodic transmission.

**ABI v4:** v0.6 adds a fixed 1,528-byte lab request and a new write-access IOCTL. The v0.6 driver uses ABI v4 and is compatible with v0.7–v0.8.2 Studio and the managed library. Do not mix ABI v3 (v0.5) and ABI v4. The driver version remains 0.6 and capture capacity is unchanged from v0.5.

## Driver implementation notes

- The driver enters NDIS through `DriverEntry` and registers filter callbacks plus an administrator/SYSTEM control device. The filter attaches to Ethernet-compatible miniports and exposes a per-instance context.
- Capture copies the selected packet, never queues an original NBL and never changes its data. Packet paths may execute at DISPATCH_LEVEL; the ring and session state use a spin lock.
- Each TX-capable instance has nonpaged data, an MDL and an NDIS buffer-list pool. The probe and lab frame are constructed in the driver from validated fields. A single 1,514-byte nonpaged data buffer and corresponding MDL are allocated per TX-capable adapter. The NBL is allocated for the send and given to NDIS; it cannot be inspected or freed by the caller after submission.
- `SubmitFrame` (shared by probe and lab sends) uses a passive-level mutex to serialize admission with Pause/Detach, and rechecks session identity after allocating the NBL. The mutex is not used by send completion. The lock ordering is passive mutex, then spin lock. No blocking wait is made while holding the spin lock.
- `JpcapSendComplete` separates our originated NBL from original upper-layer completions; it returns the latter to their caller and frees only our NBL. It records the NDIS status, clears pending state and signals TX idle.
- `JpcapPause` closes the admission gate then waits for any originated NBL to complete. The lock is released before waiting. `JpcapDetach` frees TX resources only after pause. This waiting design is intentionally simple but still requires kernel testing, including delayed completions and adapter removal.
- Capture copies are dropped when its ring fills; they are not network packet drops. No promiscuous mode or adapter packet-filter changes are performed. TX capture reflects submission, not delivery.

### IOCTL interface (ABI version 4)

| Request | Input | Output |
| --- | --- | --- |
| `LIST` | None | `JPCAP_ADAPTER_LIST` |
| `START` | `JPCAP_CONFIG` | None |
| `STOP` | None | None |
| `READ` | None | Variable-sized `JPCAP_BATCH` |
| `PROBE` | `JPCAP_PROBE_REQUEST` | None (acceptance only) |
| `TX_STATUS` | `JPCAP_TX_QUERY` | `JPCAP_TX_STATUS` |
| `SEND_LAB` | `JPCAP_LAB_REQUEST` (1,528 bytes) | None (acceptance only) |

The probe request contains version, selected adapter ID, an 8-bit datagram index and a reserved zero. The lab request uses little-endian 32-bit fields for version, adapter ID, EtherType, payload length and flags, with a six-byte destination at offset 20, two reserved zero bytes at 26, and a fixed 1,500-byte payload region at 28. The actual Ethernet header uses network byte order for the EtherType. Counters are per filter instance, not per capture session. `TX_STATUS` distinguishes a pending send from completion and reports the most recent NDIS completion status. Stopping capture does not cancel a previously accepted send; the driver's lifecycle retains all backing storage until NDIS returns it. The source MAC is taken from attach parameters; reattach after changing the MAC. Unrestricted raw TX, packet cancellation, loopback, precise scheduling and EtherCAT cyclic communication are not implemented in this prototype.

## References

- [RFC 9542: local experimental EtherTypes](https://www.rfc-editor.org/rfc/rfc9542.html)
- [Microsoft: application manifests and UAC](https://learn.microsoft.com/windows/win32/sbscs/application-manifests)
- [IETF: PCAP capture file format](https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcap/)
- [Microsoft: WDK downloads](https://learn.microsoft.com/windows-hardware/drivers/download-the-wdk)
- [Microsoft: preparing a VM or test computer for manual driver deployment](https://learn.microsoft.com/windows-hardware/drivers/develop/preparing-a-computer-for-manual-driver-deployment)
- [Microsoft: NDIS filter installation](https://learn.microsoft.com/windows-hardware/drivers/network/ndis-filter-driver-installation)
- [Microsoft: modifying filter INF requirements](https://learn.microsoft.com/windows-hardware/drivers/network/configuring-an-inf-file-for-a-modifying-filter-driver)
- [Microsoft: sending data from a filter driver](https://learn.microsoft.com/windows-hardware/drivers/network/sending-data-from-a-filter-driver)
- [Microsoft: pausing a filter module](https://learn.microsoft.com/windows-hardware/drivers/network/pausing-a-filter-module)
- [EtherCAT Technology Group: installation and diagnostics, AL Status BRD](https://www.ethercat.org/forms/france2016/download/03_EtherCAT_Installation_Troubleshooting_1609.pdf)


## Additional limitations

The driver observes only traffic visible at the selected NDIS interface, not traffic across an entire router. There is no full-session streaming export, Wi-Fi monitor mode, raw FCS capture, high-throughput guarantee or deterministic real-time behaviour. EtherCAT master logic remains JollyEtherCAT's responsibility.
