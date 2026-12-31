#ifndef JOLLY_PCAP_LAB_FRAME_H
#define JOLLY_PCAP_LAB_FRAME_H

#include "Protocol.h"

/* Used by the driver at PASSIVE_LEVEL and by the portable regression tests. The caller owns the request and destination buffer, and supplies its size. */
int JpcapValidateLabRequest(const JPCAP_LAB_REQUEST* request);
uint32_t JpcapBuildLabFrame(uint8_t* frame, uint32_t capacity, const uint8_t source[6], const JPCAP_LAB_REQUEST* request);

#endif
