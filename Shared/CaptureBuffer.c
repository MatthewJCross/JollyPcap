#include "CaptureBuffer.h"

/* Resets the ring buffer, discarding all queued frames and clearing the dropped-frame counter. */
void JpcapRingReset(JPCAP_RING* ring)
{
    /* Old records are not accessible once the count is reset. */
    ring->Head = 0;
    ring->Count = 0;
    ring->Dropped = 0;
}

/* Appends a copy of a frame to the ring buffer. Returns 1 on success, or 0 and increments the drop counter if full. */
int JpcapRingPush(JPCAP_RING* ring, const JPCAP_FRAME* frame)
{
    uint32_t tail;

    /* Never block the network stack when the client is too slow. */
    if (ring->Count == JPCAP_RING_SIZE)
    {
        ++ring->Dropped;
        return 0;
    }

    tail = (ring->Head + ring->Count) % JPCAP_RING_SIZE;
    ring->Frames[tail] = *frame;
    ++ring->Count;
    return 1;
}

/* Removes and copies queued frames in FIFO order, up to the destination capacity, and returns the number of frames read. */
uint32_t JpcapRingRead(JPCAP_RING* ring, JPCAP_FRAME* destination, uint32_t capacity)
{
    uint32_t count = 0;

    while (ring->Count != 0 && count < capacity)
    {
        destination[count] = ring->Frames[ring->Head];
        ring->Head = (ring->Head + 1) % JPCAP_RING_SIZE;
        --ring->Count;
        ++count;
    }

    return count;
}

/* Tests whether an Ethernet header matches the requested EtherType. Returns 1 for a match (or wildcard zero), otherwise 0, including invalid header lengths and out-of-range EtherType values. */
int JpcapMatchesEtherType(const uint8_t* header, uint32_t length, uint32_t etherType)
{
    uint32_t actual;

    if (length < 14 || etherType > 0xFFFFu)
    {
        return 0;
    }

    /* An explicit zero means any EtherType. Ethernet stores type big-endian. */
    actual = ((uint32_t)header[12] << 8) | header[13];
    return etherType == 0 || actual == etherType;
}