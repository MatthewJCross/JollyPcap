#include "LabFrame.h"
#include "EtherCatProbe.h"

/* Checks whether the supplied MAC address is the Ethernet broadcast address (FF:FF:FF:FF:FF:FF). */
static int IsBroadcast(const uint8_t mac[6])
{
    uint32_t i;
    for (i = 0; i < 6; ++i)
    {
        if (mac[i] != 0xFFu)
        {
            return 0;
        }
    }

    return 1;
}

/* Validates an experimental Ethernet transmission request, checking the protocol version, adapter ID, permitted EtherType, payload length, isolation flag, reserved fields and destination MAC address. Returns 1 if valid or 0 if invalid. */
int JpcapValidateLabRequest(const JPCAP_LAB_REQUEST* request)
{
    if (request == 0 || request->Version != JPCAP_VERSION || request->AdapterId == 0 || (request->EtherType != JPCAP_LAB_TYPE_1 && request->EtherType != JPCAP_LAB_TYPE_2) ||
        request->PayloadLength == 0 || request->PayloadLength > JPCAP_LAB_PAYLOAD_MAX || request->Flags != JPCAP_TX_ISOLATED || request->Reserved[0] != 0 || request->Reserved[1] != 0)
    {
        return 0;
    }

    /* Only explicit unicast or Ethernet broadcast; reject other multicast, zero MACs and reserved link-local group addresses. */
    return JpcapIsUnicastMac(request->Destination) || IsBroadcast(request->Destination);
}

/* Constructs an experimental Ethernet frame from a validated request and source MAC address, including the Ethernet header, payload and any required minimum-frame padding. Returns the constructed frame length, excluding FCS, or 0 on failure. */
uint32_t JpcapBuildLabFrame(uint8_t* frame, uint32_t capacity, const uint8_t source[6], const JPCAP_LAB_REQUEST* request)
{
    uint32_t length;
    uint32_t i;

    if (frame == 0 || !JpcapIsUnicastMac(source) || !JpcapValidateLabRequest(request))
    {
        return 0;
    }

    length = 14u + request->PayloadLength;
    if (length < JPCAP_LAB_FRAME_MIN)
    {
        length = JPCAP_LAB_FRAME_MIN;
    }

    if (capacity < length)
    {
        return 0;
    }

    /* Zero the transmitted region, including all minimum-frame padding. */
    for (i = 0; i < length; ++i)
    {
        frame[i] = 0;
    }

    for (i = 0; i < 6; ++i)
    {
        frame[i] = request->Destination[i];
        frame[6 + i] = source[i];
    }

    frame[12] = (uint8_t)(request->EtherType >> 8);
    frame[13] = (uint8_t)request->EtherType;
    for (i = 0; i < request->PayloadLength; ++i)
    {
        frame[14 + i] = request->Payload[i];
    }

    return length;
}