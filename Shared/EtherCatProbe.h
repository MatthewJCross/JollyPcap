#ifndef JOLLY_PCAP_ETHERCAT_PROBE_H
#define JOLLY_PCAP_ETHERCAT_PROBE_H

#include "Protocol.h"

/* One minimum-size Ethernet II frame without the FCS. The NIC supplies FCS. */
#define JPCAP_PROBE_FRAME_SIZE 60u
#define JPCAP_PROBE_DATAGRAM_INDEX_OFFSET 17u
#define JPCAP_PROBE_AL_STATUS 0x0130u
#define JPCAP_PROBE_BRD 0x07u

/* This is deliberately a fixed diagnostic probe, not an arbitrary write API. */
int JpcapIsUnicastMac(const uint8_t mac[6]);
int JpcapBuildEtherCatProbe(uint8_t frame[JPCAP_PROBE_FRAME_SIZE], const uint8_t mac[6], uint8_t index);
int JpcapDecodeEtherCatProbe(const uint8_t* frame, uint32_t length, uint8_t* index, uint16_t* alStatus, uint16_t* workingCounter);

#endif
