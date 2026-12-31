namespace JollyPcap.Managed
{
    public sealed record AdapterInfo(uint Id, uint InterfaceIndex, bool Running, bool ProbeAvailable, string MacAddress, string Name)
    {
        public string DisplayName => $"{Id}  |  {(Running ? "Running" : "Paused")}  |  {Name}  |  {MacAddress}";
    }

    public sealed record AdapterListing(IReadOnlyList<AdapterInfo> Adapters, uint Total);

    public enum PacketDirection : uint
    {
        Unknown = 0,
        Receive = 1,
        Transmit = 2
    }

    public sealed record EthernetFrame(ulong Timestamp100Ns, uint AdapterId, PacketDirection Direction, uint OriginalLength, ReadOnlyMemory<byte> Data)
    {
        public ushort EtherType => Data.Length >= 14 ? (ushort)((Data.Span[12] << 8) | Data.Span[13]) : (ushort)0;

        public string SourceMac => Data.Length >= 12 ? JpcapProtocol.FormatMac(Data.Span.Slice(6, 6)) : "";

        public string DestinationMac => Data.Length >= 6 ? JpcapProtocol.FormatMac(Data.Span.Slice(0, 6)) : "";

        public bool Truncated => (uint)Data.Length < OriginalLength;
    }

    public sealed record CaptureBatch(bool Active, ulong Dropped, IReadOnlyList<EthernetFrame> Frames);

    public sealed record TransmitStatus(uint AdapterId, bool Pending, uint LastNdisStatus, ulong Submitted, ulong Completed, ulong Succeeded);

    public sealed record EtherCatStatusProbe(byte Index, ushort AlStatus, ushort WorkingCounter);
}
