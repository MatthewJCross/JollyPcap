using System.Buffers.Binary;

namespace JollyPcap.Managed
{
    public sealed record PcapCapture(IReadOnlyList<EthernetFrame> Frames, uint SnapshotLength, bool NanosecondTimestamps, bool BigEndian);

    // Offline only. Never opens a device or sends a frame.
    public static class PcapReader
    {
        public const int MaxFrames = 20_000;
        public const int MaxFrameBytes = 65_535;
        public const int MaxCapturedBytes = 32 * 1024 * 1024;
        private const ulong UnixEpochFileTime = 116444736000000000UL;

        public static PcapCapture Read(Stream source)
        {
            ArgumentNullException.ThrowIfNull(source);
            Span<byte> header = stackalloc byte[24];
            ReadExact(source, header, "PCAP file header");
            uint magic = BinaryPrimitives.ReadUInt32BigEndian(header);
            bool bigEndian = magic is 0xA1B2C3D4u or 0xA1B23C4Du;
            bool nanoseconds = magic is 0xA1B23C4Du or 0x4D3CB2A1u;
            if (magic is not (0xA1B2C3D4u or 0xD4C3B2A1u or 0xA1B23C4Du or 0x4D3CB2A1u))
            {
                throw new InvalidDataException("Not a supported classic PCAP file (PCAPNG is not supported).");
            }

            if (Read16(header[4..], bigEndian) != 2 || Read16(header[6..], bigEndian) != 4)
            {
                throw new InvalidDataException("Only classic PCAP version 2.4 is supported.");
            }

            uint snapshotLength = Read32(header[16..], bigEndian);
            uint linkType = Read32(header[20..], bigEndian);
            if (snapshotLength == 0 || linkType != 1)
            {
                throw new InvalidDataException("PCAP must use Ethernet link type 1 without additional link flags, and a nonzero snapshot length.");
            }

            List<EthernetFrame> frames = new();
            long capturedBytes = 0;
            Span<byte> record = stackalloc byte[16];
            while (true)
            {
                int first = source.Read(record);
                if (first == 0)
                {
                    break;
                }

                ReadExact(source, record[first..], "PCAP packet header");
                uint seconds = Read32(record, bigEndian);
                uint fraction = Read32(record[4..], bigEndian);
                uint captured = Read32(record[8..], bigEndian);
                uint original = Read32(record[12..], bigEndian);
                if (fraction >= (nanoseconds ? 1_000_000_000u : 1_000_000u) ||
                    captured > snapshotLength || captured > original)
                {
                    throw new InvalidDataException($"Invalid PCAP record {frames.Count + 1}.");
                }

                if (frames.Count >= MaxFrames || captured > MaxFrameBytes || capturedBytes + captured > MaxCapturedBytes)
                {
                    throw new InvalidDataException("PCAP exceeds offline limits (20,000 records, 65,535 bytes per frame, 32 MiB captured data).");
                }

                byte[] data = new byte[(int)captured];
                ReadExact(source, data, $"PCAP packet {frames.Count + 1} data");
                ulong ticks = UnixEpochFileTime + (ulong)seconds * 10_000_000UL + (nanoseconds ? fraction / 100UL : fraction * 10UL);

                // Classic PCAP does not preserve the original adapter or RX/TX.
                frames.Add(new EthernetFrame(ticks, 0, PacketDirection.Unknown, original, data));
                capturedBytes += captured;
            }

            return new PcapCapture(frames.AsReadOnly(), snapshotLength, nanoseconds, bigEndian);
        }

        private static void ReadExact(Stream source, Span<byte> bytes, string name)
        {
            while (!bytes.IsEmpty)
            {
                int count = source.Read(bytes);
                if (count == 0)
                {
                    throw new InvalidDataException($"Incomplete {name}.");
                }

                bytes = bytes[count..];
            }
        }

        private static ushort Read16(ReadOnlySpan<byte> bytes, bool bigEndian)
        {
            return bigEndian ? BinaryPrimitives.ReadUInt16BigEndian(bytes) : BinaryPrimitives.ReadUInt16LittleEndian(bytes);
        }

        private static uint Read32(ReadOnlySpan<byte> bytes, bool bigEndian)
        {
            return bigEndian ? BinaryPrimitives.ReadUInt32BigEndian(bytes) : BinaryPrimitives.ReadUInt32LittleEndian(bytes);
        }
    }
}
