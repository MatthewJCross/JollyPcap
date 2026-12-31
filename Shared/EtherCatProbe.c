#include "EtherCatProbe.h"

/* Reads a 16-bit unsigned integer from a little-endian byte sequence. */
/* Ethernet EtherType is big-endian. EtherCAT datagram fields are little-endian. */
static uint16_t ReadLe16(const uint8_t* bytes)
{
    return (uint16_t)((uint16_t)bytes[0] | ((uint16_t)bytes[1] << 8));
}

/* Writes a 16-bit unsigned integer to a little-endian byte sequence. */
static void WriteLe16(uint8_t* bytes, uint16_t value)
{
    bytes[0] = (uint8_t)value;
    bytes[1] = (uint8_t)(value >> 8);
}

/* Checks whether a MAC address is a non-zero unicast address, rejecting null, multicast and broadcast addresses. */
int JpcapIsUnicastMac(const uint8_t mac[6])
{
    uint32_t i;
    uint8_t any = 0;

    if (mac == 0 || (mac[0] & 1u) != 0)
    {
        return 0;
    }

    for (i = 0; i < 6; ++i)
    {
        any |= mac[i];
    }

    return any != 0;
}

/* Constructs a fixed EtherCAT broadcast read probe for the AL Status register using the supplied source MAC address and datagram index. Returns 1 on success or 0 if the supplied parameters are invalid. */
int JpcapBuildEtherCatProbe(uint8_t frame[JPCAP_PROBE_FRAME_SIZE], const uint8_t mac[6], uint8_t index)
{
    uint32_t i;

    if (frame == 0 || !JpcapIsUnicastMac(mac))
    {
        return 0;
    }

    /* Clear the complete frame, including padding, data and initial WKC. */
    for (i = 0; i < JPCAP_PROBE_FRAME_SIZE; ++i)
    {
        frame[i] = 0;
    }

    /* Broadcast destination and the selected adapter's actual source MAC. */
    for (i = 0; i < 6; ++i)
    {
        frame[i] = 0xFF;
        frame[6 + i] = mac[i];
    }

    frame[12] = 0x88;
    frame[13] = 0xA4;

    /* EtherCAT frame header: type 1, length 14 bytes (one datagram). */
    WriteLe16(&frame[14], 0x100E);

    /* Broadcast READ of the AL Status register, never a write or state change. */
    frame[16] = JPCAP_PROBE_BRD;
    frame[JPCAP_PROBE_DATAGRAM_INDEX_OFFSET] = index;
    WriteLe16(&frame[18], 0);
    WriteLe16(&frame[20], JPCAP_PROBE_AL_STATUS);
    WriteLe16(&frame[22], 2);
    WriteLe16(&frame[24], 0);
    WriteLe16(&frame[26], 0);
    WriteLe16(&frame[28], 0);
    return 1;
}

/* Validates a captured EtherCAT AL Status probe frame and extracts its datagram index, AL Status register value and working counter. Returns 1 if recognised, or 0 if invalid or unsupported. */
int JpcapDecodeEtherCatProbe(const uint8_t* frame, uint32_t length, uint8_t* index, uint16_t* alStatus, uint16_t* workingCounter)
{
    uint16_t header;
    uint16_t datagramLength;

    /* Verify boundaries before reading any datagram fields. A captured frame need not include Ethernet padding, but must contain the complete probe. */
    if (frame == 0 || length < 30 || index == 0 || alStatus == 0 || workingCounter == 0)
    {
        return 0;
    }

    if (frame[12] != 0x88 || frame[13] != 0xA4 || frame[16] != JPCAP_PROBE_BRD)
    {
        return 0;
    }

    header = ReadLe16(&frame[14]);
    datagramLength = ReadLe16(&frame[22]);

    /* Match exactly one two-byte read datagram. The circulating flag may change as the frame goes round a slave network; no more datagrams allowed. */
    if (header != 0x100E || (datagramLength & 0xBFFFu) != 2 || ReadLe16(&frame[20]) != JPCAP_PROBE_AL_STATUS)
    {
        return 0;
    }

    *index = frame[JPCAP_PROBE_DATAGRAM_INDEX_OFFSET];
    *alStatus = ReadLe16(&frame[26]);
    *workingCounter = ReadLe16(&frame[28]);
    return 1;
}