#ifndef JOLLY_PCAP_CLIENT_H
#define JOLLY_PCAP_CLIENT_H

#include "../Shared/Protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Native static-library interface. A return value of zero indicates success;
   other values are Win32 error codes (FormatMessage/GetLastError values).
   A client handle is single-threaded; serialize calls and close it once.
   This API uses driver ABI v4 (v0.6). Rebuild all clients together.
   Allocate the large JPCAP_BATCH in heap/static storage, not on a small stack. */
typedef struct JPCAP_CLIENT JPCAP_CLIENT;

uint32_t JpcapOpen(JPCAP_CLIENT** client);
void JpcapClose(JPCAP_CLIENT* client);
uint32_t JpcapListAdapters(JPCAP_CLIENT* client, JPCAP_ADAPTER_LIST* adapters);
uint32_t JpcapStartCapture(JPCAP_CLIENT* client, uint32_t adapterId, uint32_t etherType);
uint32_t JpcapStopCapture(JPCAP_CLIENT* client);
uint32_t JpcapReadCapture(JPCAP_CLIENT* client, JPCAP_BATCH* batch);
uint32_t JpcapSendStatusProbe(JPCAP_CLIENT* client, uint32_t adapterId, uint8_t index);
/* Caller must explicitly confirm the dedicated isolated test network.
   Source MAC is supplied by the driver; permitted types are 88B5/88B6. */
uint32_t JpcapSendLabFrame(JPCAP_CLIENT* client, uint32_t adapterId, const uint8_t destination[6],
    uint32_t etherType, const uint8_t* payload, uint32_t payloadLength, uint32_t flags);
uint32_t JpcapGetTxStatus(JPCAP_CLIENT* client, uint32_t adapterId, JPCAP_TX_STATUS* status);

#ifdef __cplusplus
}
#endif
#endif
