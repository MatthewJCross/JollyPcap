using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace JollyPcap.Managed
{
    // Managed version of the native transport: direct Win32 calls, no native
    // wrapper DLL, Npcap or unmanaged memory allocated by managed callers.
    public sealed class JpcapSession : IDisposable
    {
        private readonly object _sync = new();
        private readonly SafeFileHandle _device;
        private readonly byte[] _captureBuffer = new byte[JpcapProtocol.BatchSize];
        private bool _disposed;

        public const uint ProtocolVersion = JpcapProtocol.Version;
        public const ushort EtherCatType = JpcapProtocol.EtherCat;
        public const ushort LabEtherType1 = JpcapProtocol.LabType1;
        public const ushort LabEtherType2 = JpcapProtocol.LabType2;
        public const int MaxLabPayload = JpcapProtocol.LabPayloadMax;

        private JpcapSession(SafeFileHandle device)
        {
            _device = device;
        }

        public static JpcapSession Open()
        {
            if (!OperatingSystem.IsWindows())
            {
                throw new PlatformNotSupportedException("The JollyPcap driver runs on Windows.");
            }

            SafeFileHandle handle = CreateFileW(@"\\.\JollyPcap", 0xC0000000u, 0, IntPtr.Zero, 3, 0x80, IntPtr.Zero);
            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastWin32Error();
                handle.Dispose();
                throw new Win32Exception(error, $"Cannot open JollyPcap (Windows error {error}). Check that the test driver is installed and the application is elevated.");
            }

            return new JpcapSession(handle);
        }

        public AdapterListing ListAdapters()
        {
            return JpcapProtocol.DecodeAdapters(Call(JpcapProtocol.List, null, JpcapProtocol.AdapterListSize));
        }

        public void StartCapture(uint adapterId, ushort etherType = EtherCatType)
        {
            ArgumentOutOfRangeException.ThrowIfZero(adapterId);
            Call(JpcapProtocol.Start, JpcapProtocol.Request(ProtocolVersion, adapterId, etherType), 0);
        }

        public void StopCapture()
        {
            Call(JpcapProtocol.Stop, null, 0);
        }

        public CaptureBatch ReadCapture()
        {
            lock (_sync)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                int returned = CallInto(JpcapProtocol.Read, null, _captureBuffer);
                return JpcapProtocol.DecodeBatch(_captureBuffer.AsSpan(0, returned));
            }
        }

        public void SendStatusProbe(uint adapterId, byte index)
        {
            ArgumentOutOfRangeException.ThrowIfZero(adapterId);
            // Acceptance is not completion. Poll GetTransmitStatus separately.
            Call(JpcapProtocol.Probe, JpcapProtocol.Request(ProtocolVersion, adapterId, index, 0), 0);
        }

        // Send one bounded frame on the explicitly acknowledged isolated network.
        // The selected adapter supplies the source address. The driver validates
        // the same restrictions; IOCTL success means accepted, not delivered.
        public void SendLabFrame(uint adapterId, ReadOnlySpan<byte> destination, ushort etherType, ReadOnlySpan<byte> payload, bool isolatedTestNetwork)
        {
            byte[] request = JpcapProtocol.EncodeLabRequest(adapterId, destination, etherType, payload, isolatedTestNetwork);
            Call(JpcapProtocol.SendLab, request, 0);
        }

        public TransmitStatus GetTransmitStatus(uint adapterId)
        {
            ArgumentOutOfRangeException.ThrowIfZero(adapterId);
            return JpcapProtocol.DecodeTxStatus(Call(JpcapProtocol.TxStatus, JpcapProtocol.Request(ProtocolVersion, adapterId), JpcapProtocol.TxStatusSize), adapterId);
        }

        private byte[] Call(uint code, byte[]? input, int outputSize)
        {
            // Serialize IOCTLs and Dispose to keep the SafeFileHandle valid.
            lock (_sync)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                byte[]? output = outputSize == 0 ? null : new byte[outputSize];
                int returned = CallInto(code, input, output);
                if (output == null)
                {
                    return Array.Empty<byte>();
                }

                return returned == output.Length ? output : output.AsSpan(0, returned).ToArray();
            }
        }

        // Caller owns _sync; capture reuses one large buffer and copies only
        // captured frame payloads into the returned managed objects.
        private int CallInto(uint code, byte[]? input, byte[]? output)
        {
            uint outputSize = (uint)(output?.Length ?? 0);
            bool success = DeviceIoControl(_device, code, input, (uint)(input?.Length ?? 0), output, outputSize, out uint returned, IntPtr.Zero);
            if (!success)
            {
                int error = Marshal.GetLastWin32Error();
                throw new Win32Exception(error, $"JollyPcap request 0x{code:X8} failed (Windows error {error}). {new Win32Exception(error).Message}");
            }

            if (returned > outputSize)
            {
                throw new InvalidDataException("Driver returned an invalid byte count.");
            }

            return (int)returned;
        }

        public void Dispose()
        {
            lock (_sync)
            {
                if (_disposed)
                {
                    return;
                }

                _disposed = true;
                // Closing causes the driver to stop and discard capture copies.
                // It does not prematurely free a transmitted NDIS buffer.
                _device.Dispose();
            }
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string fileName, uint desiredAccess, uint shareMode, IntPtr securityAttributes, uint creationDisposition, uint flagsAndAttributes, IntPtr templateFile);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DeviceIoControl(SafeFileHandle device, uint code, [In] byte[]? input, uint inputBytes, [Out] byte[]? output, uint outputBytes, out uint returned, IntPtr overlapped);
    }
}
