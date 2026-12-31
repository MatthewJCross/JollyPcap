#ifndef JOLLY_PCAP_PROTOCOL_H
#define JOLLY_PCAP_PROTOCOL_H

#include <stdint.h>

/* Fixed-width fields: the same layout is used by the driver and client. */
#define JPCAP_VERSION 4u
#define JPCAP_MAX_ADAPTERS 32u
#define JPCAP_NAME_LENGTH 128u
#define JPCAP_FRAME_SIZE 1600u
#define JPCAP_BATCH_SIZE 128u
#define JPCAP_RING_SIZE 4096u
#define JPCAP_RX 1u
#define JPCAP_TX 2u

#define JPCAP_ETHERCAT 0x88A4u
#define JPCAP_LAB_TYPE_1 0x88B5u
#define JPCAP_LAB_TYPE_2 0x88B6u
#define JPCAP_LAB_PAYLOAD_MAX 1500u
#define JPCAP_LAB_FRAME_MAX 1514u
#define JPCAP_LAB_FRAME_MIN 60u
#define JPCAP_TX_ISOLATED 1u

/* Describes an attached network adapter, including its identity, operational state, transmit capability, MAC address and name. */
typedef struct JPCAP_ADAPTER
{
    uint32_t Id;
    uint32_t IfIndex;
    uint32_t Running;
    uint32_t TxAvailable;
    uint8_t Mac[6];
    uint8_t Reserved[2];
    uint16_t Name[JPCAP_NAME_LENGTH];
} JPCAP_ADAPTER;

/* Contains the enumerated network adapters, protocol version, returned adapter count and total available adapter count. */
typedef struct JPCAP_ADAPTER_LIST
{
    uint32_t Version;
    uint32_t Count;
    uint32_t Total;
    JPCAP_ADAPTER Adapters[JPCAP_MAX_ADAPTERS];
} JPCAP_ADAPTER_LIST;

/* Defines the capture configuration, including the selected network adapter and optional EtherType filter. */
typedef struct JPCAP_CONFIG
{
    uint32_t Version;
    uint32_t AdapterId;
    uint32_t EtherType;
} JPCAP_CONFIG;

/* Represents a captured Ethernet frame, including its timestamp, adapter, direction, original length and captured packet data. */
typedef struct JPCAP_FRAME
{
    uint64_t Timestamp100ns;
    uint32_t AdapterId;
    uint32_t Direction;
    uint32_t OriginalLength;
    uint32_t CapturedLength;
    uint8_t Data[JPCAP_FRAME_SIZE];
} JPCAP_FRAME;

/* Contains a batch of captured Ethernet frames returned to the client, together with capture state and dropped-record count. */
typedef struct JPCAP_BATCH
{
    uint32_t Version;
    uint32_t Count;
    uint64_t Dropped;
    uint32_t Active;
    uint32_t Reserved;
    JPCAP_FRAME Frames[JPCAP_BATCH_SIZE];
} JPCAP_BATCH;

/* Expose a single fixed, read-only EtherCAT probe. The driver constructs the bytes itself, preventing arbitrary raw command injection. */
typedef struct JPCAP_PROBE_REQUEST
{
    uint32_t Version;
    uint32_t AdapterId;
    uint32_t Index;
    uint32_t Reserved;
} JPCAP_PROBE_REQUEST;

/* Fixed-size, versioned input. Only local experimental EtherTypes are admitted. The driver supplies the actual adapter source MAC. */
typedef struct JPCAP_LAB_REQUEST
{
    uint32_t Version;
    uint32_t AdapterId;
    uint32_t EtherType;
    uint32_t PayloadLength;
    uint32_t Flags;
    uint8_t Destination[6];
    uint8_t Reserved[2];
    uint8_t Payload[JPCAP_LAB_PAYLOAD_MAX];
} JPCAP_LAB_REQUEST;

/* Identifies the network adapter for which the client is requesting transmission status and statistics. */
typedef struct JPCAP_TX_QUERY
{
    uint32_t Version;
    uint32_t AdapterId;
} JPCAP_TX_QUERY;

/* Reports the transmission state of an adapter, including any pending transmission, last NDIS status and cumulative counts of submitted, completed and successful transmissions. */
typedef struct JPCAP_TX_STATUS
{
    uint32_t Version;
    uint32_t AdapterId;
    uint32_t Pending;
    uint32_t LastNdisStatus;
    uint64_t Submitted;
    uint64_t Completed;
    uint64_t Succeeded;
} JPCAP_TX_STATUS;
#endif