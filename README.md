# JollyPcap

**An independent Windows Ethernet packet capture and transport driver — proof of concept.**

JollyPcap is an experimental networking project written in native C, exploring the development of a custom Windows kernel-mode driver for capturing and transmitting Ethernet frames using the Network Driver Interface Specification (NDIS).

Established packet capture solutions such as Npcap already provide this functionality. The purpose of JollyPcap is not to reproduce every feature of those products, but to investigate whether we can develop and maintain our own lightweight driver and application programming interface, understand the underlying Windows networking architecture, and reduce dependencies on external capture libraries in future Jolly applications.

The initial use case is providing an independent Ethernet transport for JollyEtherCAT. However, JollyPcap is designed as a standalone project that can be used by other applications without requiring an EtherCAT master.

## Project objectives

- Develop a working Windows NDIS lightweight filter driver from the ground up.
- Understand the interaction between Windows kernel-mode networking and user-mode applications.
- Provide a small, reusable interface for Ethernet packet capture and controlled transmission.
- Develop native C and managed C# client libraries without a dependency on Npcap.
- Provide a practical packet analysis application for testing and demonstrating the driver.
- Investigate the suitability of the driver as a transport for future EtherCAT diagnostics and communication.

JollyPcap is a **proof of concept**, not a production-ready replacement for Npcap or Wireshark.

## Features

- Enumeration of attached Ethernet network adapters.
- Passive capture of received (RX) and transmitted (TX) Ethernet frames.
- EtherType filtering, including EtherCAT (0x88A4).
- Timestamped packet records with original and captured frame lengths.
- Bounded kernel-mode circular capture buffer containing up to 4,096 records.
- Capture batches of up to 128 records, with up to 1,600 captured bytes per frame.
- Capture statistics and ring-buffer overflow counters.
- Controlled transmission of a fixed, read-only EtherCAT AL Status diagnostic probe and restricted experimental laboratory Ethernet frames.
- Shared, versioned IOCTL interface (ABI v4).
- Native C static client library and direct managed .NET client library.
- Administrator/SYSTEM-only device access with one controlling client at a time.
- Native and managed offline regression tests.

## JollyPcap Studio

JollyPcap Studio is a WPF desktop application that demonstrates and tests the driver independently of JollyEtherCAT. It supports:

- Network adapter selection and live packet capture.
- Packet filtering and protocol decoding.
- Hexadecimal packet inspection.
- Capture counters and statistics.
- Classic PCAP file import and export.
- Offline packet inspection without a loaded driver.
- Controlled diagnostic transmission in an isolated test environment.

## Architecture

```text
JollyPcap Studio      JollyEtherCAT       Other applications
         |                  |                    |
         +------------------+--------------------+
                            |
          Native C or managed C# client library
                            |
                     IOCTL interface
                            |
                   JollyPcap.sys (NDIS)
                            |
                    Ethernet adapter
```

The driver operates as an NDIS lightweight filter. Original network traffic is passed through unchanged, while selected frame copies are stored in a bounded capture ring for retrieval by a user-mode application.

EtherCAT protocol and master functionality belong in JollyEtherCAT rather than in the driver. The driver is responsible for Ethernet transport and capture.

## Repository structure

| Directory | Description |
| --- | --- |
| `Driver/` | Native Windows NDIS filter driver and installation INF |
| `Shared/` | Driver/client protocol, IOCTL definitions, capture ring and frame helpers |
| `Library/` | Native static C client library |
| `Client/` | Native console diagnostic application |
| `Managed/` | Managed .NET client library |
| `Studio/` | WPF packet analysis application |
| `Tests/` | Native offline regression tests |
| `ManagedTests/` | Managed offline regression tests |
| `Samples/` | Sample PCAP capture for offline inspection |
| `Docs/` | Installation, usage, driver design and release history |

A development integration with JollyEtherCAT has also been provided for testing the managed transport; it is not a dependency of JollyPcap itself.

## Building

Open `JollyPcap.sln` in Visual Studio and select **Debug | x64** or **Release | x64**.

The current solution uses:

- Visual Studio with Desktop development with C++ and .NET desktop development workloads.
- Windows SDK and WDK (the supplied projects target SDK 10.0.28000.0).
- WindowsKernelModeDriver10.0 driver toolset.
- Visual C++ v145 native toolset.
- .NET 10 SDK for the managed library, tests and WPF application.
- Windows 10 x64 (minimum target build 19041) or a compatible Windows 11 test VM.

The native build produces the driver package, console application, client library and native tests. The managed projects produce their own application and library outputs. Consult the WDK build output for the matching signed INF, SYS and CAT package.

## Testing

Build and run the native offline test application, `JollyPcapTests.exe`, before installing the driver.

Run the managed offline tests from the solution root:

```powershell
dotnet run --project ManagedTests/JollyPcap.ManagedTests.csproj -c Release -p:Platform=x64
```

The portable native tests also run under GCC or Clang without the Windows driver:

```sh
sh Tests/RunPortableTests.sh
```

For an initial GUI check, open the sample capture from `Samples/OfflineSample.pcap` in JollyPcap Studio.

**Driver testing must be performed in a disposable Windows virtual machine on an isolated host-only network.** Use the matching test-signed driver package and follow the installation and VM test documentation. Do not install the experimental driver on a production system or connect it to operating industrial equipment.

## Current development status

**Version: 0.8.2 — proof of concept**

- The original v0.6 kernel driver successfully loaded in a Windows 10 VMware guest, enumerated the virtual adapter and captured RX/TX traffic.
- Local NDIS transmission completion has been observed; independent delivery and communication with physical EtherCAT devices have not yet been confirmed.
- All ten portable native regression tests passed, including ABI, capture ring and diagnostic frame validation.
- The v0.8.2 update addresses driver source warning diagnostics while retaining the existing behaviour and ABI. The Visual Studio warnings have been reported resolved.
- Further Windows VM regression, pause/detach/unload and Driver Verifier testing are required.

The JollyPcap EtherCAT transport currently supports passive diagnostics and a fixed read-only status probe, not general slave discovery, arbitrary EtherCAT requests or cyclic process-data communication.

## Documentation

- [Driver installation guide](Docs/JollyPcap_Driver_Installation_Guide.pdf)
- [Usage and VM test procedure](Docs/Usage.md)
- [Driver architecture and IOCTL ABI](Docs/DriverDesign.md)
- [Release history](Docs/ReleaseHistory.md)

## Future development

- Improve driver organisation, resource management and lifecycle stability.
- Confirm independent transmission and reception using isolated test systems.
- Investigate capture performance and reliable handling of multiple network adapters.
- Develop and validate a suitable transport interface for JollyEtherCAT.
- Improve JollyPcap Studio and client library documentation.

The selected project licence is PolyForm Noncommercial 1.0.0. Include the corresponding licence text in the repository before publication or distribution.
