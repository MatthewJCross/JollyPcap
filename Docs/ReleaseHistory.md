# JollyPcap release history

The following notes record the v0.4–v0.8 development milestones and the original validation observations. For current build and testing instructions see [README](../README.md).

## v0.8.2 — driver warning cleanup

- Made all ten file-local driver callbacks static, keeping their WDK role declarations and _Use_decl_annotations_ contracts; DriverEntry remains externally visible.
- Initialized driver locals explicitly; the large capture record is zero-initialized only after the packet passes the capture filter, as before.
- Added Driver/cpp.hint for the Visual Studio browsing parser, without redefining SAL for compilation.
- Preserved all IOCTLs, ABI v4, capture and transmit policies, projects and WDK settings. The rebuilt driver package uses 0.6.0.1 while the managed components are labelled 0.8.2.
- Portable C regression suite passed; Windows WDK build, IDE warning list, and VM runtime validation remain outstanding.

## v0.8.1 — source cleanup

- Removed generated build and IDE files from the distributed package; expanded ignore rules.
- Split the accumulated README into a quick start, usage guide, development notes and this history.
- Added a repeatable portable test runner with strict compiler diagnostics.
- Updated managed library and Studio version labels only. Driver v0.6, ABI v4, all native source, managed logic, tests and the v0.8 EtherCAT integration are unchanged.
- All ten portable C regression tests passed with GCC and undefined-behaviour sanitization. Windows builds and VM integration still need verification.

## v0.8 — JollyEtherCAT integration

The archive includes an integration edition of the existing JollyEtherCAT v1.0 RC1 source under `Integration/JollyEtherCAT`. Open its own `JollyEtherCAT.slnx` to build the WPF EtherCAT diagnostics Studio, reusable EtherCAT library, managed JollyPcap client and smoke tests. The root `JollyPcap.sln` remains the driver/native/packet analysis solution.

- Adapter selection distinguishes Virtual, Npcap and JollyPcap. Enumeration failures are handled independently, so Npcap is optional.
- `JollyPcapEtherCatTransport` implements the existing `IEtherCatTransport` exchange interface for the exact fixed read-only AL Status probe supported by ABI v4. All other requests are rejected before starting capture or transmitting.
- Passive two-second EtherCAT observation uses only the selected adapter's untagged 0x88A4 frames. The monitor decodes captured datagrams and WKC, and displays retained packet data and capture-copy counters.
- One explicit status probe per opened session, after acknowledgement of an isolated test network; no retry or cyclic send loop. NDIS success is reported independently of a matching nonzero-WKC receive.
- No kernel, INF, native client or ABI changes. If the tested v0.6 driver remains installed, no replacement is needed. The JollyPcap Studio v0.7 features remain available in the v0.8 package.

**Scope:** This is the first Npcap-independent diagnostic backend, not a replacement for the full JollyEtherCAT scan/master. The existing driver accepts only the fixed AL Status read; full slave discovery, arbitrary read-only register exchanges, mailbox, physical writes, cyclic PDOs and OP state are not available through this backend. The previous Npcap and virtual functionality is retained.

See [the integration test guide](../Integration/JollyEtherCAT/JOLLYPCAP_INTEGRATION.md) for exact build and VM testing steps. The integration is source-only and has not been built or tested on Windows in this environment.

## v0.7 — offline capture analysis

This is a managed-library and Studio release built against the already tested v0.6 driver. The entire native driver, INF, ABI v4, C library, native console and portable C tests are unchanged. If the v0.6 driver is already installed in the test VM, **do not uninstall or reinstall it for v0.7**. Rebuild the managed tests, managed library and Studio (or rebuild the solution); deploy the entire new Studio output, including its managed DLL.

- **Open PCAP** opens classic Ethernet PCAP 2.4 in disconnected/offline mode, without opening a device or submitting any frame. Both byte orders and microsecond/nanosecond timestamp formats are accepted. Nanosecond input is reduced to 100 ns internally; exported timestamps use microseconds.
- Offline limits: 20,000 frames, 32 MiB of captured packet bytes and 65,535 bytes per captured frame. Invalid headers, incomplete records, inconsistent lengths, unsupported link types and over-limit files fail without replacing the existing view. PCAPNG and additional link type flags are not supported.
- Offline direction is displayed as a dash and adapter ID is unknown. Classic PCAP cannot reconstruct adapter, direction, device counters or packet loss.
- Passive header decoding for Ethernet, up to four VLAN tags, IPv4, IPv6, standard Ethernet/IPv4 ARP, TCP, UDP, ICMP/ICMPv6, the existing fixed EtherCAT AL Status probe and experimental lab frames. IPv6 extension headers, IP fragment reassembly, TCP stream reassembly, checksums and arbitrary EtherCAT datagrams are not decoded. IPv4 fragments are identified without interpreting transport headers.
- **Display filter** searches retained/loaded records by text (protocol, MAC, IP, EtherType, RX/TX and header details). The capture EtherType still selects the driver's capture filter; the display filter never changes it. Protocol counts refer to the entire retained/loaded history, not the filtered rows or all traffic.
- Selected frames show decoded headers beside the raw hex/ASCII bytes. Lab transmission availability now checks the actual requested lab EtherType against the active capture filter and displays the reason when disabled.
- **Export PCAP** writes all retained/loaded records, even if the display filter hides some. Live records keep the 1,600-byte snapshot setting; larger imported frame copies receive an appropriately enlarged export snapshot size. Export is classic little-endian microsecond PCAP; no replay or packet injection from disk.

## Capture improvements retained from v0.5

- The nonpaged capture ring now holds 4,096 records (previously 128). The driver allocates about 6.34 MiB once at load and releases it on unload or registration failure.
- Each IOCTL read returns up to 128 records (previously 16); the full output buffer is 207,896 bytes. The native console allocates this batch on the heap; the managed session reuses a single managed read buffer.
- The console sleeps only when there are no records to read. Use `--summary` to remove per-frame terminal output and measure capture-copy read rates.
- Studio independently drains the device on a worker and refreshes the latest 1,000 frame copies about eight times per second. The retained history is bounded independently of the kernel ring.
- Both clients report capture statistics; Studio also shows the observed drop ratio, truncated records and average captured bytes and records per second.
- Studio requests administrator elevation through its application manifest. Normal double-click opens the standard UAC prompt; it does not bypass UAC. The kernel device ACL remains SYSTEM and administrators only.
- Stop capture, then use **Export PCAP** to save the retained display history (up to 1,000 records) for opening in Wireshark. This is classic PCAP 2.4, microsecond UTC timestamps, Ethernet link type, 1,600-byte snapshot size. Truncated records preserve their captured and original lengths. Classic PCAP does not include the RX/TX or adapter metadata. Evicted, dropped and unread records are not exported. Save only authorised captures; the file can contain sensitive payload data.
- The fixed read-only EtherCAT probe, rate limits, device access permissions and NDIS send/completion ownership rules are retained.

v0.5 changed the capture batch capacity; v0.6 retains those sizes and adds only the lab request and associated TX path.

### Validation on Windows 10 VMware (v0.4 baseline)

The supplied v0.4 build was tested on an Intel 82574L VMware Ethernet adapter: all six native offline checks passed, the kernel driver loaded and attached, IPv4/ARP/IPv6 TX and RX capture worked, the IPv4-only filter worked, and the single EtherCAT probe completed with NDIS status 0. Studio successfully connected, displayed captured frames and showed their hex bytes. One 30-second unrestricted capture read 39 records with zero reported ring drops; the later busy IPv4 capture read 919 records with 6,522 reported ring drops. These findings motivated v0.5; they are not v0.5 performance results.


## v0.6 — additional validation

The Windows 10 VMware v0.6 test results previously reported all ten native tests passing, successful adapter enumeration, a 30-second IPv4 summary with 40 records and zero reported ring drops, lab transmission accepted with successful NDIS completion, and a diagnostic EtherCAT probe accepted with successful completion but no slave response. The exported PCAP was independently inspected: seven valid Ethernet records (five IPv4 and two 60-byte experimental lab frames with JPCAP payload and zero padding), no truncation.

These are historical v0.6 observations, not v0.8.1 throughput measurements or independent receive-side confirmation. Driver Verifier, stress testing, unload/removal, physical EtherCAT and isolated receiving-VM confirmation remain outstanding.
