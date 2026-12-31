# Usage and VM testing

These instructions apply to the v0.8.2 source package and ABI v4 driver (package version 0.6.0.1). See [README](../README.md) for build prerequisites. Commands are run from the solution root unless otherwise noted.

## Using JollyPcap Studio

For live capture, use the matching v0.6.0.1 test-signed driver **in the isolated VM only**. For offline inspection, no driver installation or connection is necessary. Run JollyPcapStudio.exe. Its manifest requests administrator elevation automatically. The VM requires the x64 .NET 10 Windows Desktop Runtime for a framework-dependent build, or publish and transfer the entire self-contained output directory.

```powershell
dotnet publish Studio/JollyPcapStudio.csproj -c Release -r win-x64 --self-contained true -p:Platform=x64
```

1. Click **Connect**, then select a running isolated test adapter.
2. Set the hexadecimal EtherType: `0806` (ARP) for a basic passive test, `88A4` (EtherCAT) or `0000` (all visible types, only on an authorised test segment).
3. Click **Start capture**. The viewer drains the driver in an independent background reader, and shows up to 1,000 recent frames with coalesced display refreshes. When the history is full, it removes the oldest retained frame (which may be hidden by a display filter).
4. Select any frame to see decoded headers and its captured bytes. Use Display filter to narrow the displayed records without changing the driver capture filter. Driver capture drops and display evictions are separate counters. Neither represents actual Ethernet packet loss.
5. Only after the passive tests pass, select EtherCAT capture and acknowledge **Isolated test VM** to enable **Send status probe** on a capable adapter. Each click requests one fixed read-only status probe. NDIS completion counters are not confirmation of a slave response. The protocol column identifies matching probe-shaped frames; it does not authenticate replies.
6. To send a lab frame, stop the current capture and start a new capture with `0000` or `88B5`/ `88B6` matching the requested lab type. Confirm **Isolated test VM**, enter a destination MAC, lab EtherType and 1–1,500 hexadecimal payload bytes, then click **Send lab frame** exactly once. The default short lab payload is the ASCII marker JPCAP. Verify TX status and the local captured frame, and use a separate authorised receiver to confirm delivery.
7. Click **Stop**, optionally click **Export PCAP** to save the retained display history, then **Disconnect**. Exit the viewer before opening the native console.

Capture is in memory until you explicitly export retained rows. Clear display removes the rows and resets display evictions, not the session capture counters. No automatic probe, installation or transmission loop is built into the viewer. Statistics are averaged since capture start; dropped is the last observed cumulative capture-copy overflow count, not actual network packet loss. Stopping or an adapter pause can discard unread driver records, so the observed drop ratio is not an exact wire-loss measurement.

## Offline inspection quick test (no installed driver needed)

1. Build Studio and run it. Accept the existing application UAC prompt. Do not click Connect.
2. Click **Open PCAP**, select `Samples/OfflineSample.pcap` from this source package (five synthetic records, no real captured traffic).
3. Confirm five records, unknown direction (dash), no live rate/drop count, and a mix of Lab (2), UDP (1), ARP (1), EtherCAT (1). Select a lab row: the decoded panel identifies the JPCAP marker and the hex panel shows `4A 50 43 41 50`.
4. Enter `88B5` in Display filter. Exactly two rows remain; clearing the filter restores all five. The capture EtherType field is unrelated to this filter.
5. Click **Export PCAP** and save a copy. Click **Open PCAP** and open the copy. All five records and payloads should survive (even if the filter was set during export).
6. Open the seven-record PCAP exported during the v0.6 VM tests, if available. It should load all seven records; filter `88B5` to see two lab rows. This personal capture is not bundled in the release.
7. Try a deliberately truncated or non-PCAP file. Studio should show an error without losing the currently loaded capture. Click **Close PCAP** to clear offline state.

The sample is for offline viewing only; neither Open nor Export talks to the driver. Clicking Connect opens a live session and clears any offline file after connection succeeds.

## Library integration

Native applications can include `Library/JollyPcap.h` and link the static `JollyPcapClient.lib` (matching x64 and Debug/Release C runtime). Each function returns zero on success or a Win32 error code; the handle is single-threaded and must be closed once. The console application demonstrates the complete API.

C# applications can reference the managed project or its compiled DLL. The following passive-only example runs on a Windows test VM with the driver installed and an authorised isolated adapter:

```csharp
using JollyPcap.Managed;

using JpcapSession session = JpcapSession.Open();
// Example ID: replace with the isolated test adapter ID from ListAdapters().
uint selectedId = 1;
AdapterInfo adapter = session.ListAdapters().Adapters
    .Single(item => item.Id == selectedId && item.Running);

// Start a passive EtherCAT capture.
session.StartCapture(adapter.Id);
try
{
    CaptureBatch batch = session.ReadCapture();
    Console.WriteLine($"Captured {batch.Frames.Count} frames.");
}
finally
{
    session.StopCapture();
}
```

For isolated lab transmission, the native API provides `JpcapSendLabFrame(client, adapterId, destination, etherType, payload, payloadLength, JPCAP_TX_ISOLATED)` and the C# API provides `session.SendLabFrame(adapterId, destination, etherType, payload, isolatedTestNetwork: true)`. Both send one frame only and return acceptance; call the existing transmit status function for completion. Callers must have already started capture using the selected adapter and a matching capture EtherType (or 0000).

Always select the intended lab interface explicitly; IDs are assigned by the driver and may change. Use a background worker for repeated reads, and dispose the session when finished. The managed library serializes IOCTLs and disposal, and validates the ABI before exposing typed records.

## Windows VM test procedure

Use your Windows 10 (build 19041 or later) or Windows 11 VM, with a private/host-only virtual Ethernet network that is **not bridged to a physical machine network**. Take a snapshot. Do not change security settings on your development host or install this driver there. Prepare the VM for Microsoft-documented test-signed driver deployment and use the matching signed test package. Close all clients and ensure the package is signed successfully before installing it. The VM needs basic console access; the WDK and Visual Studio can remain on your host.

1. Run the portable tests in the VM first.
2. Close all clients. The existing v0.6 driver is ABI-compatible, but will not exercise the warning-cleanup build. To validate the new driver, remove the old package from an elevated VM console using `netcfg -u Jolly_Pcap` and reboot the VM before installing the new signed package. Take a snapshot first. Copy the freshly generated matching INF/SYS/CAT and public test certificate (import that certificate if changed). If the new driver is already installed, skip to enumeration.
3. From the directory containing the **v0.6.0.1 signed** package, run in an elevated VM console:

   ```cmd
   netcfg -l JollyPcap.inf -c s -i Jolly_Pcap
   ```

4. Verify VM networking and adapter enumeration:

   ```cmd
   JollyPcapTest.exe list
   ```

   The ID is assigned by the driver per loaded filter instance, and may not equal the Windows interface index. Do not assume ID 1; select a running test adapter from the list.

5. First verify passive capture using ordinary local traffic. With an example selected ID of 1:

   ```cmd
   JollyPcapTest.exe capture 1 10 0806
   ```

   Generate ordinary ARP activity on the private test segment if necessary. A cached address may not generate new ARP traffic. Confirm the capture stops and networking remains operational.

   For performance comparison, repeat the same traffic pattern with:

   ```cmd
   JollyPcapTest.exe capture 1 30 0800 --summary
   ```

   Compare records read, observed ring drops and captured bytes/s with the baseline. You can omit `--summary` for individual frame output. A zero-drop result under one workload is not a guarantee at line rate.

6. Only after passive capture passes, use the new diagnostic test on an isolated virtual adapter marked `Probe=Yes`:

   ```cmd
   JollyPcapTest.exe probe 1 --isolated
   ```

   The console starts EtherCAT capture, requests one probe, reports local TX metadata and polls NDIS completion plus RX records for up to three seconds. It does not resend. A successful NDIS completion is **not** proof of physical transmission or a slave reply. A normal isolated VM with no EtherCAT device should show no matching slave reply. If the call times out, don't send repeatedly; close the client and inspect the driver state in the VM.

7. If the passive and fixed-probe tests pass, send one lab frame, still on the dedicated host-only segment. For the example adapter ID 1:

   ```cmd
   JollyPcapTest.exe send 1 FF:FF:FF:FF:FF:FF 88B5 4A50434150 --isolated
   ```

   This constructs one 60-byte frame (including zero padding). The console reports the single submission and waits for NDIS completion. To verify delivery independently, place a second disposable test VM on the same dedicated virtual network. Install the matching driver there, enumerate its adapter ID, start `JollyPcapTest.exe capture 1 30 88B5` (replace ID as necessary), then send the single lab frame from the first VM. The receiver should show an RX frame with the destination, selected transmitting MAC, EtherType and frame length. Use Studio's hex display on the receiving VM to verify the payload marker. The absence of a receive record may also reflect virtual-switch policy; local TX and NDIS completion alone do not prove delivery.

8. Optional independent probe confirmation: place a second disposable test VM on the same private virtual switch, start a 10-second capture filtered to `88A4` on its correct adapter first, then run the one probe on the transmitting VM. If the virtual switch and receive filter pass the broadcast frame, the second VM will observe it. This is a stronger test than the sender's own TX snapshot. It does not emulate an EtherCAT slave or demonstrate a physical bus.
9. Close clients and verify removal in the VM:

   ```cmd
   netcfg -u Jolly_Pcap
   ```

   Restart if prompted. Confirm networking is still functional. If the VM hangs or crashes, preserve any crash details and revert the checkpoint. Driver Verifier should be used only in the disposable VM and only after basic installation, capture and removal work.

## Console command reference

| Command | Purpose |
| --- | --- |
| `JollyPcapTest.exe list` | Lists attached filter instances; sends nothing. |
| `JollyPcapTest.exe capture 1 10 0806` | Capture ARP for 10 seconds on example ID 1. |
| `JollyPcapTest.exe capture 1 30 0800 --summary` | IPv4 capture with aggregate statistics only. |
| `JollyPcapTest.exe capture 1 10 88A4` | Capture EtherCAT for 10 seconds; sends nothing. |
| `JollyPcapTest.exe probe 1 --isolated` | Submit one diagnostic BRD read on an isolated VM adapter. |
| `JollyPcapTest.exe send 1 FF:FF:FF:FF:FF:FF 88B5 4A50434150 --isolated` | Send one experimental test frame with a custom payload. |

Capture duration is 1–300 seconds, default 10. EtherType is hexadecimal, default `88A4`; `0000` captures all visible Ethernet types and should only be used on an authorised network. The console shows metadata, and decodes index, AL Status and WKC for matching probe-like frames. The console does not record packet data to disk; Studio exports its retained display history. An RX record with a matching index and MAC and nonzero WKC is observational, not authenticated proof of a device identity or verified bus response.

