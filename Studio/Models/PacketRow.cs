using JollyPcap.Managed;
using System.Text;

namespace JollyPcapStudio.Models
{
    public sealed class PacketRow
    {
        public EthernetFrame Frame { get; }
        public string Time { get; }
        public string Direction => Frame.Direction switch
        {
            PacketDirection.Receive => "RX",
            PacketDirection.Transmit => "TX",
            _ => "—"
        };
        public string Source { get; }
        public string Destination { get; }
        public string EtherType => Frame.Data.Length >= 14 ? $"0x{Frame.EtherType:X4}" : "—";
        public string Length => Frame.Truncated ? $"{Frame.Data.Length}/{Frame.OriginalLength}" : Frame.OriginalLength.ToString();
        public PacketAnalysis Analysis { get; }
        public string Summary => Analysis.Summary;

        public PacketRow(EthernetFrame frame)
        {
            Frame = frame;
            Source = frame.SourceMac;
            Destination = frame.DestinationMac;
            try
            {
                Time = DateTime.FromFileTimeUtc(checked((long)frame.Timestamp100Ns)).ToLocalTime().ToString("HH:mm:ss.fff");
            }
            catch (ArgumentOutOfRangeException)
            {
                Time = frame.Timestamp100Ns.ToString();
            }
            catch (OverflowException)
            {
                Time = frame.Timestamp100Ns.ToString();
            }

            Analysis = PacketDecoder.Decode(frame);
        }

        public bool Matches(string query)
        {
            return string.IsNullOrWhiteSpace(query) ||
                Source.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                Destination.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                EtherType.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                (Analysis.InnerEtherType is ushort type && $"0x{type:X4}".Contains(query, StringComparison.OrdinalIgnoreCase)) ||
                Direction.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                Analysis.Protocol.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                Analysis.Details.Contains(query, StringComparison.OrdinalIgnoreCase);
        }

        // Format the selected packet on demand, not every incoming frame.
        public string HexDump()
        {
            StringBuilder builder = new();
            ReadOnlySpan<byte> bytes = Frame.Data.Span;
            for (int offset = 0; offset < bytes.Length; offset += 16)
            {
                builder.Append($"{offset:X4}  ");
                int length = Math.Min(16, bytes.Length - offset);
                for (int i = 0; i < 16; i++)
                {
                    builder.Append(i < length ? $"{bytes[offset + i]:X2} " : "   ");
                }

                builder.Append(" ");
                for (int i = 0; i < length; i++)
                {
                    byte value = bytes[offset + i];
                    builder.Append(value >= 32 && value <= 126 ? (char)value : '.');
                }

                builder.AppendLine();
            }

            return builder.ToString();
        }
    }
}
