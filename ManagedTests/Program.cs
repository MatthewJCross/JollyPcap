using System.Buffers.Binary;
using System.Text;
using JollyPcap.Managed;

namespace JollyPcap.ManagedTests
{
    internal static class Program
    {
        private static void Main()
        {
            Check(JpcapProtocol.List == 0x126000 && JpcapProtocol.Probe == 0x12A010 && JpcapProtocol.SendLab == 0x12A018, "IOCTL codes");
            Check(JpcapProtocol.Request(4, 42, 0x88A4).SequenceEqual(new byte[] { 4, 0, 0, 0, 42, 0, 0, 0, 0xA4, 0x88, 0, 0 }), "Request encoding");

            byte[] adapters = new byte[JpcapProtocol.AdapterListSize];
            Put(adapters, 0, 4);
            Put(adapters, 4, 1);
            Put(adapters, 8, 1);
            Put(adapters, 12, 42);
            Put(adapters, 16, 7);
            Put(adapters, 20, 1);
            Put(adapters, 24, 1);
            new byte[] { 2, 17, 34, 51, 68, 85 }.CopyTo(adapters, 28);
            Encoding.Unicode.GetBytes("Test adapter").CopyTo(adapters, 36);
            AdapterInfo adapter = JpcapProtocol.DecodeAdapters(adapters).Adapters.Single();
            Check(adapter.Id == 42 && adapter.InterfaceIndex == 7 && adapter.Running && adapter.ProbeAvailable && adapter.MacAddress == "02:11:22:33:44:55" && adapter.Name == "Test adapter", "Adapter ABI");
            Put(adapters, 4, 33);
            ExpectInvalid(() => JpcapProtocol.DecodeAdapters(adapters), "Invalid adapter count");

            byte[] batch = new byte[JpcapProtocol.BatchHeaderSize + JpcapProtocol.FrameSize];
            Put(batch, 0, 4);
            Put(batch, 4, 1);
            Put(batch, 16, 1);
            Put(batch, 32, 42);
            Put(batch, 36, 1);
            Put(batch, 40, 60);
            Put(batch, 44, 30);
            byte[] probe = { 255, 255, 255, 255, 255, 255, 2, 17, 34, 51, 68, 85, 0x88, 0xA4, 0x0E, 0x10, 0x07, 42, 2, 0, 0x30, 1, 2, 0, 0, 0, 8, 0, 2, 0 };
            probe.CopyTo(batch, 48);
            EthernetFrame frame = JpcapProtocol.DecodeBatch(batch).Frames.Single();
            Check(frame.EtherType == 0x88A4 && frame.Truncated && frame.AdapterId == 42 && frame.Data.Length == 30, "Frame ABI");
            EtherCatStatusProbe? decoded = EtherCatDecoder.DecodeStatusProbe(frame.Data.Span);
            Check(decoded is { Index: 42, AlStatus: 8, WorkingCounter: 2 }, "Probe decode");
            Check(EtherCatDecoder.DecodeStatusProbe(probe.AsSpan(0, 29)) == null, "Truncated probe rejection");
            Put(batch, 44, 1601);
            ExpectInvalid(() => JpcapProtocol.DecodeBatch(batch), "Invalid capture length");
            ExpectInvalid(() => JpcapProtocol.DecodeBatch(batch.AsSpan(0, 24)), "Truncated capture batch");

            byte[] tx = new byte[JpcapProtocol.TxStatusSize];
            Put(tx, 0, 4);
            Put(tx, 4, 42);
            Put(tx, 16, 2);
            Put(tx, 24, 2);
            Put(tx, 32, 1);

            Check(JpcapProtocol.DecodeTxStatus(tx, 42) is { Submitted: 2, Completed: 2, Succeeded: 1, Pending: false }, "TX status ABI");
            Put(tx, 32, 3);
            ExpectInvalid(() => JpcapProtocol.DecodeTxStatus(tx, 42), "Invalid TX counters");

            TestLargeBatch();
            TestCaptureHistory();
            TestPcap();
            TestPcapReader();
            TestPacketDecoder();
            TestLabRequest();
            Console.WriteLine("All managed tests passed.");
        }

        private static void TestLargeBatch()
        {
            Check(JpcapProtocol.MaxBatch == 128 && JpcapProtocol.BatchSize == 207896, "ABI v4 batch capacity");
            byte[] full = new byte[JpcapProtocol.BatchSize];
            Put(full, 0, 4);
            Put(full, 4, 128);
            Put(full, 16, 1);
            for (int i = 0; i < 128; i++)
            {
                int offset = JpcapProtocol.BatchHeaderSize + i * JpcapProtocol.FrameSize;
                Put(full, offset + 8, (uint)(i + 1));
                Put(full, offset + 12, 1);
                Put(full, offset + 16, 1600);
                Put(full, offset + 20, 1600);
                full[offset + 24 + 1599] = (byte)i;
            }

            CaptureBatch decoded = JpcapProtocol.DecodeBatch(full);
            Check(decoded.Frames.Count == 128 && decoded.Frames[127].AdapterId == 128 && decoded.Frames[127].Data.Span[1599] == 127, "Full batch decoding");
            ExpectInvalid(() => JpcapProtocol.DecodeBatch(full.AsSpan(0, full.Length - 1)), "Reject partial final record");
            Put(full, 4, 129);
            ExpectInvalid(() => JpcapProtocol.DecodeBatch(full), "Reject oversized batch");
            Put(full, 4, 128);
            Put(full, 0, 3);
            ExpectInvalid(() => JpcapProtocol.DecodeBatch(full), "Reject old ABI");
        }

        private static EthernetFrame MakeFrame(PacketDirection direction, uint original, int captured)
        {
            byte[] bytes = new byte[captured];
            bytes[12] = 0x08;
            bytes[13] = 0;
            return new EthernetFrame(116444736000000000UL + 42_123_456UL, 1, direction, original, bytes);
        }

        private static void TestCaptureHistory()
        {
            CaptureAccumulator history = new(2);
            EthernetFrame first = MakeFrame(PacketDirection.Receive, 60, 60);
            EthernetFrame second = MakeFrame(PacketDirection.Transmit, 2000, 1600);
            EthernetFrame third = MakeFrame(PacketDirection.Receive, 64, 64);
            history.Add(new CaptureBatch(true, 5, new[] { first, second, third }));
            CaptureSnapshot snapshot = history.Snapshot();
            Check(snapshot.Received == 2 && snapshot.Transmitted == 1 && snapshot.Dropped == 5 && snapshot.OriginalBytes == 2124 && snapshot.CapturedBytes == 1724 && snapshot.Truncated == 1 && snapshot.Evicted == 1 && snapshot.Frames.SequenceEqual(new[] { second, third }), "Bounded history and capture totals");
            history.Add(new CaptureBatch(false, 0, Array.Empty<EthernetFrame>()));
            Check(history.Snapshot().Dropped == 5, "Inactive reset preserves last observed drops");
            Check(Math.Abs(snapshot.ObservedDropPercent - 62.5) < 0.001, "Observed drop ratio");
            history.ClearDisplay();
            snapshot = history.Snapshot();
            Check(snapshot.Frames.Count == 0 && snapshot.Records == 3 && snapshot.Evicted == 0, "Clear preserves capture statistics");
            history.StopTiming();
            double elapsed = history.Snapshot().ElapsedSeconds;
            Check(history.Snapshot().ElapsedSeconds == elapsed, "Stopped capture timing");
        }

        private static void TestPcap()
        {
            using MemoryStream stream = new();
            EthernetFrame complete = MakeFrame(PacketDirection.Receive, 60, 60);
            EthernetFrame truncated = MakeFrame(PacketDirection.Transmit, 2000, 1600);
            PcapWriter.Write(stream, new[] { complete, truncated });
            byte[] bytes = stream.ToArray();
            uint U32(int offset) => BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(offset, 4));
            Check(bytes.Length == 24 + 16 + 60 + 16 + 1600 && U32(0) == 0xA1B2C3D4 && U32(4) == 0x00040002 && U32(16) == 1600 && U32(20) == 1, "PCAP header");
            Check(U32(24) == 4 && U32(28) == 212345 && U32(32) == 60 && U32(36) == 60 && bytes.AsSpan(40, 60).SequenceEqual(complete.Data.Span), "PCAP timestamp and payload");
            Check(U32(108) == 1600 && U32(112) == 2000 && bytes.AsSpan(116, 1600).SequenceEqual(truncated.Data.Span), "PCAP truncated record lengths");
            using MemoryStream invalid = new();
            ExpectInvalid(() => PcapWriter.Write(invalid, new[] { complete with { Timestamp100Ns = 0 } }), "PCAP rejects invalid timestamp");
        }

        private static void TestPcapReader()
        {
            EthernetFrame a = MakeFrame(PacketDirection.Receive, 60, 60);
            EthernetFrame b = MakeFrame(PacketDirection.Transmit, 2000, 1600);
            using MemoryStream stream = new();
            PcapWriter.Write(stream, new[] { a, b });
            byte[] encoded = stream.ToArray();
            stream.Position = 0;
            PcapCapture capture = PcapReader.Read(stream);
            Check(capture.Frames.Count == 2 && capture.SnapshotLength == 1600 && !capture.BigEndian && !capture.NanosecondTimestamps && capture.Frames[0].Direction == PacketDirection.Unknown && capture.Frames[0].AdapterId == 0 && capture.Frames[0].Timestamp100Ns == a.Timestamp100Ns / 10 * 10 &&
                capture.Frames[0].Data.Span.SequenceEqual(a.Data.Span) && capture.Frames[1].Truncated && capture.Frames[1].OriginalLength == 2000, "PCAP offline round trip; direction unknown");

            foreach (bool big in new[] { false, true })
            {
                foreach (bool nano in new[] { false, true })
                {
                    byte[] file = MakePcap(big, nano, new byte[60], 60);
                    using MemoryStream input = new(file);
                    PcapCapture parsed = PcapReader.Read(input);
                    ulong expected = 116444736000000000UL + 10_000_000UL + (nano ? 1234567UL : 1234560UL);
                    Check(parsed.BigEndian == big && parsed.NanosecondTimestamps == nano && parsed.Frames.Single().Timestamp100Ns == expected, $"PCAP endian / precision {big}/{nano}");
                }
            }

            using MemoryStream empty = new(encoded[..24]);
            Check(PcapReader.Read(empty).Frames.Count == 0, "Empty classic PCAP");
            byte[] shortFile = MakePcap(false, false, new byte[8], 60);
            using MemoryStream shortInput = new(shortFile);
            EthernetFrame shortFrame = PcapReader.Read(shortInput).Frames.Single();
            Check(shortFrame.Truncated && shortFrame.Data.Length == 8, "Import short captured Ethernet headers");
            using MemoryStream shortOutput = new();
            PcapWriter.Write(shortOutput, new[] { shortFrame });
            shortOutput.Position = 0;
            Check(PcapReader.Read(shortOutput).Frames.Single().Data.Length == 8, "Re-export short imported record");

            byte[] larger = MakePcap(false, false, new byte[9000], 9000);
            using MemoryStream jumbo = new(larger);
            EthernetFrame jumboFrame = PcapReader.Read(jumbo).Frames.Single();
            using MemoryStream jumboOutput = new();
            PcapWriter.Write(jumboOutput, new[] { jumboFrame }, 9000);
            jumboOutput.Position = 0;
            Check(PcapReader.Read(jumboOutput).Frames.Single().Data.Length == 9000, "Larger offline frame round trip");

            ExpectInvalid(() => PcapReader.Read(new MemoryStream(encoded[..23])), "Reject incomplete global header");
            ExpectInvalid(() => PcapReader.Read(new MemoryStream(encoded[..30])), "Reject incomplete record header");
            ExpectInvalid(() => PcapReader.Read(new MemoryStream(encoded[..^1])), "Reject incomplete packet data");
            byte[] invalid = (byte[])encoded.Clone();
            invalid[0] = 0;
            ExpectInvalid(() => PcapReader.Read(new MemoryStream(invalid)), "Reject wrong PCAP magic");
            invalid = (byte[])encoded.Clone();
            Put(invalid, 20, 101);
            ExpectInvalid(() => PcapReader.Read(new MemoryStream(invalid)), "Reject non-Ethernet PCAP");
            invalid = (byte[])encoded.Clone();
            Put(invalid, 28, 1_000_000);
            ExpectInvalid(() => PcapReader.Read(new MemoryStream(invalid)), "Reject out-of-range microseconds");
            invalid = (byte[])encoded.Clone();
            Put(invalid, 32, 1601);
            ExpectInvalid(() => PcapReader.Read(new MemoryStream(invalid)), "Reject captured length above snaplen");
            invalid = (byte[])encoded.Clone();
            Put(invalid, 36, 59);
            ExpectInvalid(() => PcapReader.Read(new MemoryStream(invalid)), "Reject captured length above original");
            byte[] oversized = MakePcap(false, false, new byte[65536], 65536);
            ExpectInvalid(() => PcapReader.Read(new MemoryStream(oversized)), "Reject oversized offline frame");
            byte[] record = MakePcap(false, false, Array.Empty<byte>(), 0);
            using MemoryStream tooMany = new();
            tooMany.Write(record.AsSpan(0, 24));
            for (int i = 0; i <= PcapReader.MaxFrames; i++)
            {
                tooMany.Write(record.AsSpan(24));
            }

            tooMany.Position = 0;
            ExpectInvalid(() => PcapReader.Read(tooMany), "Reject over-limit record count");

            byte[] fullRecord = MakePcap(false, false, new byte[32768], 32768);
            using MemoryStream tooLarge = new();
            tooLarge.Write(fullRecord.AsSpan(0, 24));
            for (int i = 0; i <= PcapReader.MaxCapturedBytes / 32768; i++)
            {
                tooLarge.Write(fullRecord.AsSpan(24));
            }

            tooLarge.Position = 0;
            ExpectInvalid(() => PcapReader.Read(tooLarge), "Reject over-limit capture bytes");
        }

        private static byte[] MakePcap(bool big, bool nano, byte[] data, uint original)
        {
            byte[] bytes = new byte[40 + data.Length];
            void Write16(int offset, ushort value)
            {
                if (big)
                {
                    BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(offset), value);
                }
                else
                {
                    BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(offset), value);
                }
            }

            void Write32(int offset, uint value)
            {
                if (big)
                {
                    BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(offset), value);
                }
                else
                {
                    BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(offset), value);
                }
            }

            Write32(0, nano ? 0xA1B23C4Du : 0xA1B2C3D4u);
            Write16(4, 2);
            Write16(6, 4);
            Write32(16, 262144);
            Write32(20, 1);
            Write32(24, 1);
            Write32(28, nano ? 123456789u : 123456u);
            Write32(32, (uint)data.Length);
            Write32(36, original);
            data.CopyTo(bytes, 40);
            return bytes;
        }

        private static void TestPacketDecoder()
        {
            EthernetFrame Frame(byte[] bytes) => new(116444736000000000UL, 0, PacketDirection.Unknown, (uint)bytes.Length, bytes);
            byte[] udp = Convert.FromHexString("FFFFFFFFFFFF02010203040508004500001C0000000040110000C0A80001C0A8000204D2003500080000");
            PacketAnalysis decoded = PacketDecoder.Decode(Frame(udp));
            Check(decoded.Protocol == "UDP" && decoded.Summary.Contains("1234 → 53") && decoded.Details.Contains("192.168.0.1"), "IPv4 UDP addresses and ports");
            byte[] tcp = Convert.FromHexString("FFFFFFFFFFFF0201020304050800450000280000000040060000C0A80001C0A8000204D201BB00000000000000005002000000000000");
            Check(PacketDecoder.Decode(Frame(tcp)).Summary.Contains("1234 → 443"), "IPv4 TCP addresses and ports");
            byte[] vlan = udp[..12].Concat(Convert.FromHexString("8100002A0800")).Concat(udp[14..]).ToArray();
            decoded = PacketDecoder.Decode(Frame(vlan));
            Check(decoded.Protocol == "UDP" && decoded.InnerEtherType == 0x0800 && decoded.Details.Contains("VLAN 1: ID 42"), "VLAN inner EtherType decoding");
            byte[] arp = Convert.FromHexString("FFFFFFFFFFFF02010203040508060001080006040001020102030405C0A80001000000000000C0A80002");
            decoded = PacketDecoder.Decode(Frame(arp));
            Check(decoded.Protocol == "ARP" && decoded.Summary.Contains("Request") && decoded.Details.Contains("192.168.0.2"), "ARP request addresses");
            byte[] ipv6 = Convert.FromHexString("FFFFFFFFFFFF02010203040586DD6000000000043A40000000000000000000000000000000010000000000000000000000000000000280000000");
            Check(PacketDecoder.Decode(Frame(ipv6)).Protocol == "ICMPv6", "IPv6 ICMPv6 header");
            byte[] probe = Convert.FromHexString("FFFFFFFFFFFF02010203040588A40E10072A000030010200000008000200");
            Check(PacketDecoder.Decode(Frame(probe)).Summary.Contains("WKC 2"), "EtherCAT probe detail");
            byte[] lab = Convert.FromHexString("FFFFFFFFFFFF02010203040588B54A50434150");
            Check(PacketDecoder.Decode(Frame(lab)).Summary.Contains("JPCAP"), "Lab marker detail");
            byte[] fragmented = (byte[])udp.Clone();
            fragmented[20] = 0x20;
            Check(PacketDecoder.Decode(Frame(fragmented)).Summary.Contains("fragment"), "Avoid transport decoding for IPv4 fragments");
            byte[] invalid = (byte[])udp.Clone();
            invalid[16] = 0;
            invalid[17] = 1;
            Check(PacketDecoder.Decode(Frame(invalid)).Summary.Contains("length"), "Invalid IPv4 length");
            Check(PacketDecoder.Decode(Frame(vlan[..15])).Summary.Contains("Incomplete VLAN"), "Truncated VLAN header");

            // All prefixes of known packets, plus deterministic arbitrary data,
            // must be inspectable without reading past captured bytes.
            foreach (byte[] bytes in new[] { udp, tcp, vlan, arp, ipv6, probe, lab })
            {
                for (int length = 0; length <= bytes.Length; length++)
                {
                    _ = PacketDecoder.Decode(Frame(bytes[..length]));
                }
            }

            Random random = new(7);
            for (int i = 0; i < 1000; i++)
            {
                byte[] bytes = new byte[random.Next(0, 180)];
                random.NextBytes(bytes);
                if (bytes.Length >= 14)
                {
                    ushort type = new ushort[] { 0x0800, 0x86DD, 0x0806, 0x8100, 0x88A4, 0x88B5 }[i % 6];
                    BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(12), type);
                }

                _ = PacketDecoder.Decode(Frame(bytes));
            }

            Check(true, "Short prefixes and malformed frame corpus are bounded");
        }

        private static void TestLabRequest()
        {
            byte[] destination = { 2, 17, 34, 51, 68, 85 };
            byte[] payload = { 0xCA, 0xFE, 1 };
            byte[] request = JpcapProtocol.EncodeLabRequest(7, destination, 0x88B5, payload, true);
            uint U32(int offset) => BinaryPrimitives.ReadUInt32LittleEndian(request.AsSpan(offset, 4));
            Check(request.Length == 1528 && U32(0) == 4 && U32(4) == 7 && U32(8) == 0x88B5 && U32(12) == 3 && U32(16) == 1 && request.AsSpan(20, 6).SequenceEqual(destination) && request[26] == 0 && request[27] == 0 && request.AsSpan(28, 3).SequenceEqual(payload) && request.AsSpan(31).ToArray().All(value => value == 0), "Lab request ABI and zero tail");
            byte[] maximum = Enumerable.Range(0, 1500).Select(value => (byte)(value % 256)).ToArray();
            byte[] broadcast = Enumerable.Repeat((byte)255, 6).ToArray();
            byte[] maxRequest = JpcapProtocol.EncodeLabRequest(1, broadcast, 0x88B6, maximum, true);
            Check(maxRequest.AsSpan(28).SequenceEqual(maximum), "Maximum lab request");
            ExpectArgument(() => JpcapProtocol.EncodeLabRequest(1, destination, 0x88A4, payload, true), "Reject EtherCAT lab type");
            ExpectArgument(() => JpcapProtocol.EncodeLabRequest(1, destination, 0x88B5, payload, false), "Require isolation acknowledgement");
            ExpectArgument(() => JpcapProtocol.EncodeLabRequest(1, destination, 0x88B5, new byte[1501], true), "Reject oversized lab payload");
            ExpectArgument(() => JpcapProtocol.EncodeLabRequest(1, destination, 0x88B5, Array.Empty<byte>(), true), "Reject empty lab payload");
            ExpectArgument(() => JpcapProtocol.EncodeLabRequest(1, new byte[6], 0x88B5, payload, true), "Reject zero destination");
            ExpectArgument(() => JpcapProtocol.EncodeLabRequest(1, new byte[] { 1, 0, 0, 0, 0, 0 }, 0x88B5, payload, true), "Reject multicast destination");
        }

        private static void ExpectArgument(Action action, string name)
        {
            try
            {
                action();
            }
            catch (ArgumentException)
            {
                Console.WriteLine($"PASS: {name}");
                return;
            }

            throw new InvalidOperationException($"FAILED: {name}");
        }

        private static void Put(byte[] bytes, int offset, uint value)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(offset, 4), value);
        }

        private static void Check(bool result, string name)
        {
            if (!result)
            {
                throw new InvalidOperationException($"FAILED: {name}");
            }

            Console.WriteLine($"PASS: {name}");
        }

        private static void ExpectInvalid(Action action, string name)
        {
            try
            {
                action();
            }
            catch (InvalidDataException)
            {
                Console.WriteLine($"PASS: {name}");
                return;
            }

            throw new InvalidOperationException($"FAILED: {name}");
        }
    }
}
