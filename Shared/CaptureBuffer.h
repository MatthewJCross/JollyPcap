#ifndef JOLLY_PCAP_CAPTURE_BUFFER_H
#define JOLLY_PCAP_CAPTURE_BUFFER_H

#include "Protocol.h"

/* The caller supplies synchronization. No dynamic allocation or OS API here. */
typedef struct JPCAP_RING
{
    uint32_t Head;
    uint32_t Count;
    uint64_t Dropped;
    JPCAP_FRAME Frames[JPCAP_RING_SIZE];
} JPCAP_RING;

void JpcapRingReset(JPCAP_RING* ring);
int JpcapRingPush(JPCAP_RING* ring, const JPCAP_FRAME* frame);
uint32_t JpcapRingRead(JPCAP_RING* ring, JPCAP_FRAME* destination, uint32_t capacity);
int JpcapMatchesEtherType(const uint8_t* header, uint32_t length, uint32_t etherType);

#endif
