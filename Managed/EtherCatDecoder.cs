using System.Buffers.Binary;

namespace JollyPcap.Managed
{
    public static class EtherCatDecoder
    {
        // This decoder recognises the same fixed BRD AL Status frame as the
        // native test application. It is not a general EtherCAT master parser.
        public static EtherCatStatusProbe? DecodeStatusProbe(ReadOnlySpan<byte> frame)
        {
            if (frame.Length < 30 || frame[12] != 0x88 || frame[13] != 0xA4 || frame[16] != 0x07)
            {
                return null;
            }

            if (ReadLe16(frame, 14) != 0x100E || (ReadLe16(frame, 22) & 0xBFFF) != 2 || ReadLe16(frame, 20) != 0x0130)
            {
                return null;
            }

            return new EtherCatStatusProbe(frame[17], ReadLe16(frame, 26), ReadLe16(frame, 28));
        }

        private static ushort ReadLe16(ReadOnlySpan<byte> frame, int offset)
        {
            return BinaryPrimitives.ReadUInt16LittleEndian(frame.Slice(offset, 2));
        }
    }
}
