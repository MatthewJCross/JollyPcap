#ifdef NDEBUG
#undef NDEBUG
#endif

#include <assert.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include "../Shared/CaptureBuffer.h"
#include "../Shared/EtherCatProbe.h"
#include "../Shared/LabFrame.h"

/* These portable tests exercise the shared code without a driver or WDK. */
static JPCAP_RING ring;
static JPCAP_FRAME frame;
static JPCAP_FRAME output[JPCAP_BATCH_SIZE];

static void TestAbi(void)
{
    assert(sizeof(JPCAP_CONFIG) == 12);
    assert(sizeof(JPCAP_ADAPTER) == 280);
    assert(offsetof(JPCAP_ADAPTER, Name) == 24);
    assert(sizeof(JPCAP_ADAPTER_LIST) == 8972);
    assert(sizeof(JPCAP_PROBE_REQUEST) == 16);
    assert(sizeof(JPCAP_TX_QUERY) == 8);
    assert(sizeof(JPCAP_LAB_REQUEST) == 1528);
    assert(offsetof(JPCAP_LAB_REQUEST, Destination) == 20);
    assert(offsetof(JPCAP_LAB_REQUEST, Payload) == 28);
    assert(sizeof(JPCAP_TX_STATUS) == 40);
    assert(offsetof(JPCAP_TX_STATUS, Submitted) == 16);
    assert(sizeof(JPCAP_FRAME) == 1624);
    assert(offsetof(JPCAP_FRAME, Data) == 24);
    assert(offsetof(JPCAP_BATCH, Frames) == 24);
    assert(JPCAP_VERSION == 4);
    assert(JPCAP_RING_SIZE == 4096);
    assert(JPCAP_BATCH_SIZE == 128);
    assert(sizeof(JPCAP_BATCH) == 207896);
    puts("PASS: fixed-width driver/client ABI");
}

static void TestEtherType(void)
{
    uint8_t header[14] = { 0 };
    header[12] = 0x88;
    header[13] = 0xA4;
    assert(JpcapMatchesEtherType(header, sizeof(header), JPCAP_ETHERCAT));
    assert(JpcapMatchesEtherType(header, sizeof(header), 0));
    assert(!JpcapMatchesEtherType(header, sizeof(header), 0x0800));
    assert(!JpcapMatchesEtherType(header, 13, 0));
    assert(!JpcapMatchesEtherType(header, sizeof(header), 0x10000));
    puts("PASS: EtherCAT, all-types, wrong-type and short-header checks");
}

static void TestRing(void)
{
    uint32_t i;
    uint32_t j;
    uint32_t next = 0;
    JpcapRingReset(&ring);
    assert(JpcapRingRead(&ring, output, JPCAP_BATCH_SIZE) == 0);
    for (i = 0; i < JPCAP_RING_SIZE; ++i)
    {
        frame.AdapterId = i;
        assert(JpcapRingPush(&ring, &frame));
    }
    assert(!JpcapRingPush(&ring, &frame));
    assert(ring.Dropped == 1);
    assert(ring.Count == JPCAP_RING_SIZE);
    assert(JpcapRingRead(&ring, output, JPCAP_BATCH_SIZE) == JPCAP_BATCH_SIZE);
    for (i = 0; i < JPCAP_BATCH_SIZE; ++i)
    {
        assert(output[i].AdapterId == next++);
        frame.AdapterId = JPCAP_RING_SIZE + i;
        assert(JpcapRingPush(&ring, &frame));
    }
    /* Reading and adding records above forced the tail to wrap. */
    while ((j = JpcapRingRead(&ring, output, JPCAP_BATCH_SIZE)) != 0)
    {
        for (i = 0; i < j; ++i)
        {
            assert(output[i].AdapterId == next++);
        }
    }
    assert(next == JPCAP_RING_SIZE + JPCAP_BATCH_SIZE);
    assert(ring.Count == 0);
    puts("PASS: ring overflow, FIFO ordering and wrap-around");
}

static void TestBurst(void)
{
    uint32_t i;
    uint32_t count;
    uint32_t expected = 0;
    JpcapRingReset(&ring);
    for (i = 0; i < JPCAP_RING_SIZE; ++i)
    {
        frame.AdapterId = i;
        assert(JpcapRingPush(&ring, &frame));
    }

    assert(JpcapRingRead(&ring, output, 0) == 0);
    assert(JpcapRingRead(&ring, output, 73) == 73);
    for (i = 0; i < 73; ++i)
    {
        assert(output[i].AdapterId == expected++);
        frame.AdapterId = JPCAP_RING_SIZE + i;
        assert(JpcapRingPush(&ring, &frame));
    }

    /* Cross the physical end of the ring in the middle of a read batch. */
    while ((count = JpcapRingRead(&ring, output, JPCAP_BATCH_SIZE)) != 0)
    {
        for (i = 0; i < count; ++i)
        {
            assert(output[i].AdapterId == expected++);
        }
    }

    assert(expected == JPCAP_RING_SIZE + 73);
    assert(ring.Dropped == 0);
    assert(ring.Count == 0);
    puts("PASS: 4096-record burst, partial drain and cross-boundary batch");
}

static void TestReset(void)
{
    memset(&frame, 0, sizeof(frame));
    frame.CapturedLength = 16;
    frame.Data[0] = 0xA5;
    assert(JpcapRingPush(&ring, &frame));
    frame.Data[0] = 0;
    assert(JpcapRingRead(&ring, output, 1) == 1);
    assert(output[0].CapturedLength == 16 && output[0].Data[0] == 0xA5);
    assert(JpcapRingPush(&ring, &frame));
    JpcapRingReset(&ring);
    assert(ring.Dropped == 0);
    assert(JpcapRingRead(&ring, output, 1) == 0);
    puts("PASS: records are copied and reset discards unread records");
}

static void TestProbe(void)
{
    const uint8_t mac[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
    const uint8_t multicast[6] = { 0x03, 0x11, 0x22, 0x33, 0x44, 0x55 };
    const uint8_t zero[6] = { 0 };
    const uint8_t expected[30] = {
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0x02, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x88, 0xA4,
        0x0E, 0x10,
        0x07, 0x42, 0x00, 0x00, 0x30, 0x01, 0x02, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00
    };
    uint8_t packet[JPCAP_PROBE_FRAME_SIZE];
    uint32_t i;
    uint8_t index;
    uint16_t status;
    uint16_t wkc;

    assert(JpcapIsUnicastMac(mac));
    assert(!JpcapIsUnicastMac(multicast));
    assert(!JpcapIsUnicastMac(zero));
    assert(!JpcapIsUnicastMac(NULL));
    memset(packet, 0xA5, sizeof(packet));
    assert(JpcapBuildEtherCatProbe(packet, mac, 0x42));
    assert(memcmp(packet, expected, sizeof(expected)) == 0);
    for (i = (uint32_t)sizeof(expected); i < sizeof(packet); ++i)
    {
        assert(packet[i] == 0);
    }
    assert(!JpcapBuildEtherCatProbe(packet, zero, 0));
    assert(!JpcapBuildEtherCatProbe(NULL, mac, 0));
    assert(!JpcapBuildEtherCatProbe(packet, multicast, 0));
    assert(!JpcapBuildEtherCatProbe(packet, NULL, 0));
    puts("PASS: exact fixed read-only EtherCAT probe and zero padding");

    assert(JpcapDecodeEtherCatProbe(packet, sizeof(packet), &index, &status, &wkc));
    assert(index == 0x42 && status == 0 && wkc == 0);
    /* Synthesize a returned read result; the AL state and WKC are LE16. */
    packet[18] = 2;
    packet[26] = 8;
    packet[28] = 2;
    assert(JpcapDecodeEtherCatProbe(packet, 30, &index, &status, &wkc));
    assert(index == 0x42 && status == 8 && wkc == 2);
    for (i = 0; i < 30; ++i)
    {
        assert(!JpcapDecodeEtherCatProbe(packet, i, &index, &status, &wkc));
    }
    packet[23] = 0x40;
    assert(JpcapDecodeEtherCatProbe(packet, 30, &index, &status, &wkc));
    packet[23] = 0x80;
    assert(!JpcapDecodeEtherCatProbe(packet, 30, &index, &status, &wkc));
    packet[23] = 0;
    packet[16] = 0x08;
    assert(!JpcapDecodeEtherCatProbe(packet, 30, &index, &status, &wkc));
    packet[16] = 0x07;
    packet[20] = 0x31;
    assert(!JpcapDecodeEtherCatProbe(packet, 30, &index, &status, &wkc));
    packet[20] = 0x30;
    packet[14] = 0x0F;
    assert(!JpcapDecodeEtherCatProbe(packet, 30, &index, &status, &wkc));
    packet[14] = 0x0E;
    packet[13] = 0;
    assert(!JpcapDecodeEtherCatProbe(packet, 30, &index, &status, &wkc));
    packet[13] = 0xA4;
    assert(!JpcapDecodeEtherCatProbe(NULL, 30, &index, &status, &wkc));
    assert(!JpcapDecodeEtherCatProbe(packet, 30, NULL, &status, &wkc));
    puts("PASS: probe reply decode, lengths, flags, address and command checks");
}

static void TestLabFrame(void)
{
    const uint8_t source[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
    const uint8_t unicast[6] = { 0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE };
    const uint8_t zero[6] = { 0 };
    JPCAP_LAB_REQUEST request = { 0 };
    uint8_t frame[JPCAP_LAB_FRAME_MAX];
    uint32_t i;

    request.Version = JPCAP_VERSION;
    request.AdapterId = 1;
    request.EtherType = JPCAP_LAB_TYPE_1;
    request.PayloadLength = 3;
    request.Flags = JPCAP_TX_ISOLATED;
    memset(request.Destination, 0xFF, sizeof(request.Destination));
    request.Payload[0] = 0xCA;
    request.Payload[1] = 0xFE;
    request.Payload[2] = 0x01;
    memset(frame, 0xCC, sizeof(frame));
    assert(JpcapValidateLabRequest(&request));
    assert(JpcapBuildLabFrame(frame, sizeof(frame), source, &request) == 60);
    assert(memcmp(frame, request.Destination, 6) == 0);
    assert(memcmp(frame + 6, source, 6) == 0);
    assert(frame[12] == 0x88 && frame[13] == 0xB5);
    assert(memcmp(frame + 14, request.Payload, 3) == 0);
    for (i = 17; i < 60; ++i)
    {
        assert(frame[i] == 0);
    }
    assert(frame[60] == 0xCC);
    puts("PASS: lab Ethernet address/type construction and zero padding");

    memcpy(request.Destination, unicast, 6);
    request.EtherType = JPCAP_LAB_TYPE_2;
    request.PayloadLength = JPCAP_LAB_PAYLOAD_MAX;
    for (i = 0; i < JPCAP_LAB_PAYLOAD_MAX; ++i)
    {
        request.Payload[i] = (uint8_t)i;
    }
    assert(JpcapBuildLabFrame(frame, sizeof(frame), source, &request) == JPCAP_LAB_FRAME_MAX);
    assert(memcmp(frame, unicast, 6) == 0);
    assert(frame[13] == 0xB6 && memcmp(frame + 14, request.Payload, 1500) == 0);
    assert(JpcapBuildLabFrame(frame, JPCAP_LAB_FRAME_MAX - 1, source, &request) == 0);
    assert(JpcapBuildLabFrame(frame, sizeof(frame), zero, &request) == 0);
    request.PayloadLength = 1501;
    assert(!JpcapValidateLabRequest(&request));
    request.PayloadLength = 0;
    assert(!JpcapValidateLabRequest(&request));
    request.PayloadLength = 1;
    puts("PASS: maximum lab payload and buffer bounds");

    request.EtherType = 0x88A4;
    assert(!JpcapValidateLabRequest(&request));
    request.EtherType = 0x0800;
    assert(!JpcapValidateLabRequest(&request));
    request.EtherType = 0x8100;
    assert(!JpcapValidateLabRequest(&request));
    request.EtherType = JPCAP_LAB_TYPE_1;
    request.Flags = 0;
    assert(!JpcapValidateLabRequest(&request));
    request.Flags = JPCAP_TX_ISOLATED | 2u;
    assert(!JpcapValidateLabRequest(&request));
    request.Flags = JPCAP_TX_ISOLATED;
    request.Reserved[0] = 1;
    assert(!JpcapValidateLabRequest(&request));
    request.Reserved[0] = 0;
    memcpy(request.Destination, zero, 6);
    assert(!JpcapValidateLabRequest(&request));
    request.Destination[0] = 1;
    assert(!JpcapValidateLabRequest(&request));
    memcpy(request.Destination, unicast, 6);
    request.AdapterId = 0;
    assert(!JpcapValidateLabRequest(&request));
    request.AdapterId = 1;
    request.Version = 3;
    assert(!JpcapValidateLabRequest(&request));
    assert(!JpcapValidateLabRequest(NULL));
    puts("PASS: reject unsupported types, missing acknowledgement, invalid addresses and ABI");
}

int main(void)
{
    TestAbi();
    TestEtherType();
    TestRing();
    TestBurst();
    TestReset();
    TestProbe();
    TestLabFrame();
    puts("All portable tests passed.");
    return 0;
}
