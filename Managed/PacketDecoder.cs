using System.Buffers.Binary;
using System.Net;
using System.Text;

namespace JollyPcap.Managed
{
    public sealed record PacketAnalysis(string Protocol, string Summary, string Details, ushort? InnerEtherType);

    // Passive header inspection only. No reassembly, payload interpretation or network operations.
    public static class PacketDecoder
    {
        public static PacketAnalysis Decode(EthernetFrame frame)
        {
            ReadOnlySpan<byte> bytes = frame.Data.Span;
            StringBuilder details = new();
            details.AppendLine($"Captured: {bytes.Length} bytes | Original: {frame.OriginalLength} bytes");
            if (frame.Truncated)
            {
                details.AppendLine("Capture is truncated.");
            }

            if (bytes.Length < 14)
            {
                return new PacketAnalysis("Incomplete", "Short Ethernet header", details.AppendLine("Ethernet header incomplete.").ToString(), null);
            }

            details.AppendLine($"Ethernet: {frame.SourceMac} → {frame.DestinationMac}");
            ushort type = U16(bytes, 12);
            details.AppendLine($"Outer type/length: 0x{type:X4}");
            int offset = 14;
            int vlanCount = 0;
            while (type is 0x8100 or 0x88A8)
            {
                if (bytes.Length - offset < 4)
                {
                    return Finish("VLAN", "Incomplete VLAN tag", null, details);
                }

                if (vlanCount == 4)
                {
                    return Finish("VLAN", "More than four VLAN tags (not decoded)", null, details);
                }

                ushort tci = U16(bytes, offset);
                details.AppendLine($"VLAN {++vlanCount}: ID {tci & 0xFFF}, PCP {tci >> 13}, DEI {(tci >> 12) & 1}");
                type = U16(bytes, offset + 2);
                offset += 4;
            }

            if (vlanCount > 0)
            {
                details.AppendLine($"Inner type/length: 0x{type:X4}");
            }

            ReadOnlySpan<byte> payload = bytes[offset..];
            switch (type)
            {
                case 0x0800:
                    return DecodeIpv4(payload, type, details);

                case 0x86DD:
                    return DecodeIpv6(payload, type, details);

                case 0x0806:
                    return DecodeArp(payload, type, details);

                case 0x88A4:
                    return DecodeEtherCat(bytes, payload, type, vlanCount, details);

                case 0x88B5:
                case 0x88B6:
                    bool marker = payload.StartsWith("JPCAP"u8);
                    details.AppendLine($"Local experimental EtherType: 0x{type:X4}");
                    if (marker)
                    {
                        details.AppendLine("Payload begins with the JPCAP lab marker.");
                    }

                    return Finish("Lab", marker ? "Lab | JPCAP marker" : "Local experimental (lab)", type, details);

                default:
                    return type <= 1500 ? Finish("802.3", $"IEEE 802.3 length {type}", type, details) : Finish("Other", $"EtherType 0x{type:X4}", type, details);
            }
        }

        private static PacketAnalysis DecodeIpv4(ReadOnlySpan<byte> data, ushort type, StringBuilder details)
        {
            if (data.Length < 20 || data[0] >> 4 != 4)
            {
                return Finish("IPv4", "Incomplete or invalid IPv4 header", type, details);
            }

            int headerLength = (data[0] & 0xF) * 4;
            int totalLength = U16(data, 2);
            if (headerLength < 20 || totalLength < headerLength || data.Length < headerLength)
            {
                return Finish("IPv4", "Invalid or incomplete IPv4 lengths", type, details);
            }

            string source = new IPAddress(data.Slice(12, 4)).ToString();
            string destination = new IPAddress(data.Slice(16, 4)).ToString();
            byte next = data[9];
            details.AppendLine($"IPv4: {source} → {destination}");
            details.AppendLine($"Header: {headerLength} bytes | Total: {totalLength} bytes | TTL: {data[8]} | Protocol: {next}");
            if (data.Length < totalLength)
            {
                details.AppendLine("IPv4 payload incomplete.");
            }

            int fragment = U16(data, 6);
            if ((fragment & 0x3FFF) != 0)
            {
                details.AppendLine($"Fragment offset: {(fragment & 0x1FFF) * 8} bytes | More fragments: {(fragment & 0x2000) != 0}");
                return Finish("IPv4", $"IPv4 fragment | {source} → {destination}", type, details);
            }

            ReadOnlySpan<byte> transport = data.Slice(headerLength, Math.Min(totalLength, data.Length) - headerLength);
            return Transport(transport, totalLength - headerLength, next, false, type, source, destination, details);
        }

        private static PacketAnalysis DecodeIpv6(ReadOnlySpan<byte> data, ushort type, StringBuilder details)
        {
            if (data.Length < 40 || data[0] >> 4 != 6)
            {
                return Finish("IPv6", "Incomplete or invalid IPv6 header", type, details);
            }

            string source = new IPAddress(data.Slice(8, 16)).ToString();
            string destination = new IPAddress(data.Slice(24, 16)).ToString();
            int payloadLength = U16(data, 4);
            byte next = data[6];
            details.AppendLine($"IPv6: {source} → {destination}");
            details.AppendLine($"Payload: {payloadLength} bytes | Hop limit: {data[7]} | Next header: {next}");
            if (data.Length - 40 < payloadLength)
            {
                details.AppendLine("IPv6 payload incomplete.");
            }

            // Do not guess where transport starts when there are extension headers,
            // fragmentation, or a jumbogram. They remain visible in the hex view.
            if (payloadLength == 0 || next is not (6 or 17 or 58))
            {
                return Finish("IPv6", $"IPv6 | {source} → {destination}", type, details);
            }

            ReadOnlySpan<byte> transport = data.Slice(40, Math.Min(payloadLength, data.Length - 40));
            return Transport(transport, payloadLength, next, true, type, source, destination, details);
        }

        private static PacketAnalysis Transport(ReadOnlySpan<byte> data, int declaredLength, byte protocol, bool ipv6, ushort type, string source, string destination, StringBuilder details)
        {
            string addresses = $"{source} → {destination}";
            if (protocol is 6 or 17)
            {
                string name = protocol == 6 ? "TCP" : "UDP";
                int minimum = protocol == 6 ? 20 : 8;
                if (declaredLength < minimum || data.Length < minimum)
                {
                    return Finish(name, $"{name} header incomplete or invalid | {addresses}", type, details);
                }

                int sourcePort = U16(data, 0);
                int destinationPort = U16(data, 2);
                if (protocol == 6)
                {
                    int tcpHeader = (data[12] >> 4) * 4;
                    if (tcpHeader < 20 || tcpHeader > declaredLength || tcpHeader > data.Length)
                    {
                        return Finish(name, $"TCP header length incomplete or invalid | {addresses}", type, details);
                    }

                    details.AppendLine($"TCP header: {tcpHeader} bytes | Flags: 0x{data[13]:X2}");
                }
                else
                {
                    int udpLength = U16(data, 4);
                    if (udpLength < 8 || udpLength > declaredLength)
                    {
                        return Finish(name, $"Invalid UDP length | {addresses}", type, details);
                    }

                    details.AppendLine($"UDP length: {udpLength} bytes");
                }

                details.AppendLine($"{name} ports: {sourcePort} → {destinationPort}");
                return Finish(name, $"{name} | {sourcePort} → {destinationPort} | {addresses}", type, details);
            }

            if ((!ipv6 && protocol == 1) || (ipv6 && protocol == 58))
            {
                string name = ipv6 ? "ICMPv6" : "ICMP";
                if (declaredLength < 4 || data.Length < 4)
                {
                    return Finish(name, $"{name} header incomplete | {addresses}", type, details);
                }

                details.AppendLine($"{name} type: {data[0]} | Code: {data[1]}");
                return Finish(name, $"{name} | Type {data[0]}, code {data[1]} | {addresses}", type, details);
            }

            string ip = ipv6 ? "IPv6" : "IPv4";
            return Finish(ip, $"{ip} | {addresses}", type, details);
        }

        private static PacketAnalysis DecodeArp(ReadOnlySpan<byte> data, ushort type, StringBuilder details)
        {
            if (data.Length < 8)
            {
                return Finish("ARP", "Incomplete ARP header", type, details);
            }

            ushort hardware = U16(data, 0);
            ushort protocol = U16(data, 2);
            int hardwareLength = data[4];
            int protocolLength = data[5];
            ushort operation = U16(data, 6);
            details.AppendLine($"ARP hardware: {hardware} | Protocol: 0x{protocol:X4} | Operation: {operation}");
            if (data.Length < 8 + 2 * (hardwareLength + protocolLength))
            {
                return Finish("ARP", "Incomplete ARP address data", type, details);
            }

            if (hardware != 1 || protocol != 0x0800 || hardwareLength != 6 || protocolLength != 4)
            {
                return Finish("ARP", $"ARP operation {operation}", type, details);
            }

            string source = new IPAddress(data.Slice(14, 4)).ToString();
            string destination = new IPAddress(data.Slice(24, 4)).ToString();
            details.AppendLine($"Sender: {source} ({JpcapProtocol.FormatMac(data.Slice(8, 6))})");
            details.AppendLine($"Target: {destination} ({JpcapProtocol.FormatMac(data.Slice(18, 6))})");
            string name = operation == 1 ? "Request" : operation == 2 ? "Reply" : $"Operation {operation}";
            return Finish("ARP", $"ARP {name} | {source} → {destination}", type, details);
        }

        private static PacketAnalysis DecodeEtherCat(ReadOnlySpan<byte> frame, ReadOnlySpan<byte> payload, ushort type, int vlanCount, StringBuilder details)
        {
            if (payload.Length < 2)
            {
                return Finish("EtherCAT", "Incomplete EtherCAT header", type, details);
            }

            ushort header = BinaryPrimitives.ReadUInt16LittleEndian(payload);
            int length = header & 0x07FF;
            details.AppendLine($"EtherCAT header: 0x{header:X4} | Declared length: {length} bytes");
            if (payload.Length - 2 < length)
            {
                return Finish("EtherCAT", "Incomplete EtherCAT data", type, details);
            }

            EtherCatStatusProbe? probe = vlanCount == 0 ? EtherCatDecoder.DecodeStatusProbe(frame) : null;
            if (probe != null)
            {
                details.AppendLine($"BRD AL Status (0x0130) | Index: {probe.Index:X2} | AL: 0x{probe.AlStatus:X4} | WKC: {probe.WorkingCounter}");
                return Finish("EtherCAT", $"BRD 0130 | Index {probe.Index:X2} | AL {probe.AlStatus:X4} | WKC {probe.WorkingCounter}", type, details);
            }

            return Finish("EtherCAT", $"EtherCAT | {length} declared data bytes", type, details);
        }

        private static ushort U16(ReadOnlySpan<byte> data, int offset)
        {
            return BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset, 2));
        }

        private static PacketAnalysis Finish(string protocol, string summary, ushort? type, StringBuilder details)
        {
            return new PacketAnalysis(protocol, summary, details.AppendLine(summary).ToString(), type);
        }
    }
}
