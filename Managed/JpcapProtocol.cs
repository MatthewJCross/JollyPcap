using System.Buffers.Binary;
using System.Text;

namespace JollyPcap.Managed
{
    // Explicit byte offsets mirror Shared/Protocol.h. Never marshal a kernel
    // structure using the current CLR's implicit packing or Boolean layout.
    internal static class JpcapProtocol
    {
        internal const uint Version = 4;
        internal const ushort EtherCat = 0x88A4;
        internal const ushort LabType1 = 0x88B5;
        internal const ushort LabType2 = 0x88B6;
        internal const int LabPayloadMax = 1500;
        internal const int LabRequestSize = 28 + LabPayloadMax;
        internal const int AdapterSize = 280;
        internal const int MaxAdapters = 32;
        internal const int AdapterListSize = 12 + MaxAdapters * AdapterSize;
        internal const int FrameSize = 1624;
        internal const int FrameDataSize = 1600;
        internal const int BatchHeaderSize = 24;
        internal const int MaxBatch = 128;
        internal const int BatchSize = BatchHeaderSize + MaxBatch * FrameSize;
        internal const int TxStatusSize = 40;

        // CTL_CODE(FILE_DEVICE_NETWORK, function, METHOD_BUFFERED, access).
        internal const uint List = (0x12u << 16) | (1u << 14) | (0x800u << 2);
        internal const uint Start = (0x12u << 16) | (2u << 14) | (0x801u << 2);
        internal const uint Stop = (0x12u << 16) | (2u << 14) | (0x802u << 2);
        internal const uint Read = (0x12u << 16) | (1u << 14) | (0x803u << 2);
        internal const uint Probe = (0x12u << 16) | (2u << 14) | (0x804u << 2);
        internal const uint TxStatus = (0x12u << 16) | (1u << 14) | (0x805u << 2);
        internal const uint SendLab = (0x12u << 16) | (2u << 14) | (0x806u << 2);

        internal static byte[] Request(params uint[] fields)
        {
            byte[] bytes = new byte[fields.Length * 4];
            for (int i = 0; i < fields.Length; i++)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(i * 4), fields[i]);
            }

            return bytes;
        }

        internal static byte[] EncodeLabRequest(uint adapterId, ReadOnlySpan<byte> destination, ushort etherType, ReadOnlySpan<byte> payload, bool isolatedTestNetwork)
        {
            ArgumentOutOfRangeException.ThrowIfZero(adapterId);
            if (!isolatedTestNetwork)
            {
                throw new ArgumentException("Confirm the dedicated isolated test network before sending.", nameof(isolatedTestNetwork));
            }

            if (etherType != LabType1 && etherType != LabType2)
            {
                throw new ArgumentOutOfRangeException(nameof(etherType), "Only experimental EtherTypes 88B5 and 88B6 are allowed.");
            }

            if (destination.Length != 6)
            {
                throw new ArgumentException("Destination MAC must contain exactly six bytes.", nameof(destination));
            }

            bool broadcast = true;
            bool any = false;
            foreach (byte value in destination)
            {
                broadcast &= value == 0xFF;
                any |= value != 0;
            }

            if (!broadcast && (!any || (destination[0] & 1) != 0))
            {
                throw new ArgumentException("Use a unicast MAC or Ethernet broadcast.", nameof(destination));
            }

            if (payload.Length == 0 || payload.Length > LabPayloadMax)
            {
                throw new ArgumentOutOfRangeException(nameof(payload), "Enter 1 to 1500 payload bytes.");
            }

            byte[] request = new byte[LabRequestSize];
            BinaryPrimitives.WriteUInt32LittleEndian(request, Version);
            BinaryPrimitives.WriteUInt32LittleEndian(request.AsSpan(4), adapterId);
            BinaryPrimitives.WriteUInt32LittleEndian(request.AsSpan(8), etherType);
            BinaryPrimitives.WriteUInt32LittleEndian(request.AsSpan(12), (uint)payload.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(request.AsSpan(16), 1);
            destination.CopyTo(request.AsSpan(20, 6));
            payload.CopyTo(request.AsSpan(28));
            return request;
        }

        internal static AdapterListing DecodeAdapters(ReadOnlySpan<byte> bytes)
        {
            if (bytes.Length != AdapterListSize || U32(bytes, 0) != Version)
            {
                throw new InvalidDataException("Adapter listing does not match JollyPcap driver ABI v4. Install the matching v0.6 driver.");
            }

            uint count = U32(bytes, 4);
            uint total = U32(bytes, 8);
            if (count > MaxAdapters || total < count)
            {
                throw new InvalidDataException("Invalid adapter count.");
            }

            List<AdapterInfo> adapters = new((int)count);
            for (int i = 0; i < (int)count; i++)
            {
                ReadOnlySpan<byte> item = bytes.Slice(12 + i * AdapterSize, AdapterSize);
                if (U32(item, 0) == 0 || U32(item, 8) > 1 || U32(item, 12) > 1)
                {
                    throw new InvalidDataException("Invalid adapter entry.");
                }

                string name = Encoding.Unicode.GetString(item.Slice(24, 256));
                int terminator = name.IndexOf('\0');
                if (terminator >= 0)
                {
                    name = name[..terminator];
                }

                adapters.Add(new AdapterInfo(U32(item, 0), U32(item, 4), U32(item, 8) != 0, U32(item, 12) != 0, FormatMac(item.Slice(16, 6)), name));
            }

            return new AdapterListing(adapters.AsReadOnly(), total);
        }

        internal static CaptureBatch DecodeBatch(ReadOnlySpan<byte> bytes)
        {
            if (bytes.Length < BatchHeaderSize || U32(bytes, 0) != Version)
            {
                throw new InvalidDataException("Invalid capture batch header or ABI.");
            }

            uint count = U32(bytes, 4);
            uint active = U32(bytes, 16);
            if (count > MaxBatch || active > 1 || U32(bytes, 20) != 0 || bytes.Length != BatchHeaderSize + (int)count * FrameSize)
            {
                throw new InvalidDataException("Invalid capture batch length or flags.");
            }

            List<EthernetFrame> frames = new((int)count);
            for (int i = 0; i < (int)count; i++)
            {
                ReadOnlySpan<byte> row = bytes.Slice(BatchHeaderSize + i * FrameSize, FrameSize);
                uint adapter = U32(row, 8);
                uint direction = U32(row, 12);
                uint original = U32(row, 16);
                uint captured = U32(row, 20);
                if (adapter == 0 || (direction != 1 && direction != 2) || captured < 14 || captured > FrameDataSize || captured > original)
                {
                    throw new InvalidDataException("Invalid Ethernet capture record.");
                }

                // Copy only the bytes actually captured, never padding.
                frames.Add(new EthernetFrame(U64(row, 0), adapter, (PacketDirection)direction, original, row.Slice(24, (int)captured).ToArray()));
            }

            return new CaptureBatch(active != 0, U64(bytes, 8), frames.AsReadOnly());
        }

        internal static TransmitStatus DecodeTxStatus(ReadOnlySpan<byte> bytes, uint adapterId)
        {
            if (bytes.Length != TxStatusSize || U32(bytes, 0) != Version || U32(bytes, 4) != adapterId || U32(bytes, 8) > 1)
            {
                throw new InvalidDataException("Invalid transmit status or ABI.");
            }

            ulong submitted = U64(bytes, 16);
            ulong completed = U64(bytes, 24);
            ulong succeeded = U64(bytes, 32);
            if (succeeded > completed || completed > submitted)
            {
                throw new InvalidDataException("Invalid transmit counters.");
            }

            return new TransmitStatus(adapterId, U32(bytes, 8) != 0, U32(bytes, 12), submitted, completed, succeeded);
        }

        internal static string FormatMac(ReadOnlySpan<byte> mac)
        {
            return string.Join(":", mac.ToArray().Select(value => value.ToString("X2")));
        }

        private static uint U32(ReadOnlySpan<byte> bytes, int offset)
        {
            return BinaryPrimitives.ReadUInt32LittleEndian(bytes.Slice(offset, 4));
        }

        private static ulong U64(ReadOnlySpan<byte> bytes, int offset)
        {
            return BinaryPrimitives.ReadUInt64LittleEndian(bytes.Slice(offset, 8));
        }
    }
}
