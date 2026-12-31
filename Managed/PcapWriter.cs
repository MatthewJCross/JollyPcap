using System.Buffers.Binary;

namespace JollyPcap.Managed
{
    // Classic little-endian PCAP 2.4, LINKTYPE_ETHERNET, microsecond UTC time.
    // This exports captured copies, not reconstructed or replayable wire traffic.
    public static class PcapWriter
    {
        private const ulong UnixEpochFileTime = 116444736000000000UL;
        private const ulong TicksPerSecond = 10_000_000UL;

        public static void Write(Stream destination, IEnumerable<EthernetFrame> frames)
        {
            Write(destination, frames, JpcapProtocol.FrameDataSize);
        }

        public static void Write(Stream destination, IEnumerable<EthernetFrame> frames, uint snapshotLength)
        {
            ArgumentNullException.ThrowIfNull(destination);
            ArgumentNullException.ThrowIfNull(frames);

            if (snapshotLength == 0 || snapshotLength > PcapReader.MaxFrameBytes)
            {
                throw new ArgumentOutOfRangeException(nameof(snapshotLength));
            }

            Span<byte> header = stackalloc byte[24];
            header.Clear();
            BinaryPrimitives.WriteUInt32LittleEndian(header, 0xA1B2C3D4u);
            BinaryPrimitives.WriteUInt16LittleEndian(header[4..], 2);
            BinaryPrimitives.WriteUInt16LittleEndian(header[6..], 4);
            BinaryPrimitives.WriteUInt32LittleEndian(header[16..], snapshotLength);
            BinaryPrimitives.WriteUInt32LittleEndian(header[20..], 1);
            destination.Write(header);

            Span<byte> record = stackalloc byte[16];
            foreach (EthernetFrame frame in frames)
            {
                if (frame.Timestamp100Ns < UnixEpochFileTime || (frame.Direction != PacketDirection.Unknown && frame.Data.Length < 14) || (uint)frame.Data.Length > snapshotLength || (uint)frame.Data.Length > frame.OriginalLength)
                {
                    throw new InvalidDataException("Invalid capture record for PCAP export.");
                }

                ulong ticks = frame.Timestamp100Ns - UnixEpochFileTime;
                ulong seconds = ticks / TicksPerSecond;
                if (seconds > uint.MaxValue)
                {
                    throw new InvalidDataException("Timestamp is outside the classic PCAP time range.");
                }

                BinaryPrimitives.WriteUInt32LittleEndian(record, (uint)seconds);
                BinaryPrimitives.WriteUInt32LittleEndian(record[4..], (uint)((ticks % TicksPerSecond) / 10));
                BinaryPrimitives.WriteUInt32LittleEndian(record[8..], (uint)frame.Data.Length);
                BinaryPrimitives.WriteUInt32LittleEndian(record[12..], frame.OriginalLength);
                destination.Write(record);
                destination.Write(frame.Data.Span);
            }
        }
    }
}
