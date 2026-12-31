#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <errno.h>
#include <wchar.h>
#include <string.h>
#include "../Library/JollyPcap.h"
#include "../Shared/EtherCatProbe.h"

/* The console uses the reusable native static library, just like a future
   native EtherCAT application. All errors are ordinary Win32 error codes. */
static int Check(uint32_t result, const wchar_t* operation)
{
    if (result != ERROR_SUCCESS)
    {
        fwprintf(stderr, L"%ls failed (Windows error %u). Check driver installation, elevation and ABI.\n", operation, result);
        return 0;
    }
    return 1;
}

static int GetAdapters(JPCAP_CLIENT* device, JPCAP_ADAPTER_LIST* list)
{
    return Check(JpcapListAdapters(device, list), L"List adapters");
}

static void PrintAdapters(const JPCAP_ADAPTER_LIST* list)
{
    uint32_t i;
    const JPCAP_ADAPTER* adapter;

    wprintf(L"Capture ID  IfIndex  State    Probe    Adapter / MAC\n");
    for (i = 0; i < list->Count; ++i)
    {
        adapter = &list->Adapters[i];
        wprintf(L"%10u %8u  %-7ls  %-7ls  %.*ls  %02X:%02X:%02X:%02X:%02X:%02X\n",
            adapter->Id, adapter->IfIndex, adapter->Running ? L"Running" : L"Paused",
            adapter->TxAvailable ? L"Yes" : L"No", (int)JPCAP_NAME_LENGTH, (const wchar_t*)adapter->Name,
            (unsigned)adapter->Mac[0], (unsigned)adapter->Mac[1], (unsigned)adapter->Mac[2],
            (unsigned)adapter->Mac[3], (unsigned)adapter->Mac[4], (unsigned)adapter->Mac[5]);
    }
    if (list->Count == 0)
    {
        wprintf(L"No compatible filter instances attached. Check the VM adapter binding.\n");
    }
    if (list->Total > list->Count)
    {
        wprintf(L"Only the first %u instances are shown.\n", list->Count);
    }
}

static void PrintFrame(const JPCAP_FRAME* frame)
{
    const uint8_t* d = frame->Data;
    unsigned type;
    uint8_t index;
    uint16_t alStatus;
    uint16_t workingCounter;

    /* Display Ethernet metadata, and decode fields of our fixed read probe. */
    if (frame->CapturedLength < 14 || frame->CapturedLength > JPCAP_FRAME_SIZE || frame->CapturedLength > frame->OriginalLength)
    {
        return;
    }
    type = ((unsigned)d[12] << 8) | d[13];
    wprintf(L"%ls  %02X:%02X:%02X:%02X:%02X:%02X -> %02X:%02X:%02X:%02X:%02X:%02X  0x%04X  %u bytes%ls\n",
        frame->Direction == JPCAP_RX ? L"RX" : L"TX",
        (unsigned)d[6], (unsigned)d[7], (unsigned)d[8], (unsigned)d[9], (unsigned)d[10], (unsigned)d[11],
        (unsigned)d[0], (unsigned)d[1], (unsigned)d[2], (unsigned)d[3], (unsigned)d[4], (unsigned)d[5],
        type, frame->OriginalLength, frame->CapturedLength < frame->OriginalLength ? L" (truncated)" : L"");

    if (JpcapDecodeEtherCatProbe(d, frame->CapturedLength, &index, &alStatus, &workingCounter))
    {
        wprintf(L"    BRD AL Status: index=%u status=0x%04X WKC=%u\n",
            (unsigned)index, (unsigned)alStatus, (unsigned)workingCounter);
    }
}

static int ReadBatch(JPCAP_CLIENT* device, JPCAP_BATCH* batch)
{
    if (!Check(JpcapReadCapture(device, batch), L"Read capture"))
    {
        return 0;
    }
    if (!batch->Active)
    {
        fwprintf(stderr, L"Capture ended: adapter paused or detached.\n");
        return 0;
    }
    return 1;
}

static int GetTxStatus(JPCAP_CLIENT* device, unsigned id, JPCAP_TX_STATUS* status)
{
    return Check(JpcapGetTxStatus(device, id, status), L"Read transmit status");
}

static int Capture(JPCAP_CLIENT* device, unsigned id, unsigned seconds, unsigned etherType, int summary)
{
    JPCAP_BATCH* batch = (JPCAP_BATCH*)malloc(sizeof(*batch));
    ULONGLONG started;
    ULONGLONG deadline;
    ULONGLONG elapsed;
    uint64_t received = 0;
    uint64_t capturedBytes = 0;
    uint64_t originalBytes = 0;
    uint64_t truncated = 0;
    uint64_t dropped = 0;
    uint64_t rx = 0;
    uint64_t tx = 0;
    uint32_t i;
    int success = 1;
    double actualSeconds;
    double dropRate;

    if (batch == NULL)
    {
        fwprintf(stderr, L"Unable to allocate capture batch.\n");
        return 0;
    }

    if (!Check(JpcapStartCapture(device, id, etherType), L"Start capture"))
    {
        free(batch);
        return 0;
    }
    wprintf(L"Capturing adapter %u for %u seconds; EtherType %04X (0000 = all)%ls.\n",
        id, seconds, etherType, summary ? L"; summary only" : L"");
    started = GetTickCount64();
    deadline = started + (ULONGLONG)seconds * 1000u;

    /* Drain immediately while records are available. Console formatting is
       optional to avoid blocking the reader on a slow terminal. */
    while (GetTickCount64() < deadline)
    {
        if (!ReadBatch(device, batch))
        {
            success = 0;
            break;
        }

        dropped = batch->Dropped;
        received += batch->Count;
        for (i = 0; i < batch->Count; ++i)
        {
            const JPCAP_FRAME* frame = &batch->Frames[i];
            capturedBytes += frame->CapturedLength;
            originalBytes += frame->OriginalLength;
            if (frame->CapturedLength < frame->OriginalLength)
            {
                ++truncated;
            }

            if (frame->Direction == JPCAP_RX)
            {
                ++rx;
            }
            else
            {
                ++tx;
            }

            if (!summary)
            {
                PrintFrame(frame);
            }
        }
        if (batch->Count == 0)
        {
            Sleep(1);
        }
    }

    elapsed = GetTickCount64() - started;
    if (!Check(JpcapStopCapture(device), L"Stop capture"))
    {
        success = 0;
    }

    free(batch);
    actualSeconds = elapsed == 0 ? 0.001 : (double)elapsed / 1000.0;
    dropRate = received == 0 && dropped == 0 ? 0.0 :
        100.0 * (double)dropped / ((double)received + (double)dropped);
    wprintf(L"Records read: %llu; last reported ring drops: %llu.\n", (unsigned long long)received, (unsigned long long)dropped);
    wprintf(L"RX: %llu; TX: %llu; truncated: %llu.\n",
        (unsigned long long)rx, (unsigned long long)tx, (unsigned long long)truncated);
    wprintf(L"Captured bytes: %llu; original record bytes: %llu.\n",
        (unsigned long long)capturedBytes, (unsigned long long)originalBytes);
    wprintf(L"Read rate: %.1f records/s; %.1f captured bytes/s; observed drop ratio: %.2f%%.\n",
        (double)received / actualSeconds, (double)capturedBytes / actualSeconds, dropRate);
    wprintf(L"Capture-copy statistics only; unread records may remain at stop.\n");
    return success;
}

static int Probe(JPCAP_CLIENT* device, unsigned id)
{
    JPCAP_ADAPTER_LIST list;
    uint8_t requestIndex;
    JPCAP_TX_STATUS before;
    JPCAP_TX_STATUS status;
    JPCAP_BATCH* batch;
    ULONGLONG deadline;
    uint32_t i;
    uint8_t adapterMac[6] = { 0 };
    int available = 0;
    int completed = 0;
    int success = 0;
    int submitted = 0;
    int reply = 0;
    uint8_t index;
    uint16_t alStatus;
    uint16_t wkc;

    if (!GetAdapters(device, &list))
    {
        return 0;
    }
    for (i = 0; i < list.Count; ++i)
    {
        if (list.Adapters[i].Id == id && list.Adapters[i].Running && list.Adapters[i].TxAvailable)
        {
            memcpy(adapterMac, list.Adapters[i].Mac, sizeof(adapterMac));
            available = 1;
            break;
        }
    }
    if (!available)
    {
        fwprintf(stderr, L"Select a running adapter that reports Probe=Yes.\n");
        return 0;
    }

    batch = (JPCAP_BATCH*)malloc(sizeof(*batch));
    if (batch == NULL)
    {
        fwprintf(stderr, L"Unable to allocate capture batch.\n");
        return 0;
    }

    /* The driver uses its own MAC and builds only a single status-read frame. */
    requestIndex = (uint8_t)(GetTickCount64() & 0xFFu);
    if (!Check(JpcapStartCapture(device, id, JPCAP_ETHERCAT), L"Start capture"))
    {
        free(batch);
        return 0;
    }

    if (GetTxStatus(device, id, &before) && !before.Pending &&
        Check(JpcapSendStatusProbe(device, id, requestIndex), L"Submit status probe"))
    {
        submitted = 1;
        wprintf(L"Probe accepted by driver (index %u). Waiting for NDIS completion...\n", (unsigned)requestIndex);
        deadline = GetTickCount64() + 3000u;

        /* Wait briefly for completion and incoming frame copies. No resends. */
        while (GetTickCount64() < deadline)
        {
            if (!GetTxStatus(device, id, &status) || !ReadBatch(device, batch))
            {
                success = 0;
                break;
            }

            for (i = 0; i < batch->Count; ++i)
            {
                const JPCAP_FRAME* frame = &batch->Frames[i];
                PrintFrame(frame);
                if (frame->Direction == JPCAP_RX && frame->CapturedLength <= JPCAP_FRAME_SIZE &&
                    frame->CapturedLength <= frame->OriginalLength &&
                    JpcapDecodeEtherCatProbe(frame->Data, frame->CapturedLength, &index, &alStatus, &wkc) &&
                    memcmp(frame->Data + 6, adapterMac, sizeof(adapterMac)) == 0 &&
                    index == requestIndex && wkc != 0)
                {
                    reply = 1;
                }
            }

            if (!completed && status.Submitted == before.Submitted + 1u &&
                status.Completed == before.Completed + 1u && !status.Pending)
            {
                completed = 1;
                success = status.Succeeded == before.Succeeded + 1u && status.LastNdisStatus == 0;
                wprintf(L"NDIS completion: 0x%08X (%ls).\n", (unsigned)status.LastNdisStatus,
                    success ? L"success" : L"failure");
            }

            if (completed && (!success || reply))
            {
                break;
            }

            Sleep(20);
        }
    }
    else
    {
        fwprintf(stderr, L"Probe was not accepted (possibly a prior send is pending).\n");
    }

    if (submitted && !completed)
    {
        fwprintf(stderr, L"No completion observed before timeout. The driver retains the buffer until NDIS returns it.\n");
    }
    if (completed && success)
    {
        wprintf(L"%ls\n", reply ? L"Observed a matching RX status-read datagram with nonzero WKC." :
            L"No matching slave response observed (normal on an isolated VM with no EtherCAT slave).");
        wprintf(L"NDIS success is not proof of an on-wire frame or a responding slave.\n");
    }

    /* Stop capture on every path. A pending send remains owned by NDIS. */
    if (!Check(JpcapStopCapture(device), L"Stop capture"))
    {
        success = 0;
    }
    free(batch);
    return success && completed;
}

static int SendLab(JPCAP_CLIENT* device, unsigned id, const uint8_t destination[6],
    unsigned etherType, const uint8_t* payload, unsigned payloadLength)
{
    JPCAP_BATCH* batch = (JPCAP_BATCH*)malloc(sizeof(*batch));
    JPCAP_TX_STATUS before;
    JPCAP_TX_STATUS state;
    ULONGLONG deadline;
    uint32_t i;
    int accepted = 0;
    int completed = 0;
    int success = 0;

    if (batch == NULL)
    {
        fwprintf(stderr, L"Unable to allocate capture batch.\n");
        return 0;
    }

    if (!Check(JpcapStartCapture(device, id, etherType), L"Start lab capture"))
    {
        free(batch);
        return 0;
    }

    if (GetTxStatus(device, id, &before) && !before.Pending &&
        Check(JpcapSendLabFrame(device, id, destination, etherType, payload, payloadLength,
            JPCAP_TX_ISOLATED), L"Submit lab frame"))
    {
        accepted = 1;
        wprintf(L"One lab frame accepted: EtherType 0x%04X, %u payload bytes.\n", etherType, payloadLength);
        deadline = GetTickCount64() + 3000u;
        while (GetTickCount64() < deadline)
        {
            if (!ReadBatch(device, batch) || !GetTxStatus(device, id, &state))
            {
                break;
            }

            for (i = 0; i < batch->Count; ++i)
            {
                PrintFrame(&batch->Frames[i]);
            }

            if (!state.Pending && state.Submitted == before.Submitted + 1u &&
                state.Completed == before.Completed + 1u)
            {
                completed = 1;
                success = state.LastNdisStatus == 0 && state.Succeeded == before.Succeeded + 1u;
                wprintf(L"NDIS completion: 0x%08X (%ls).\n", (unsigned)state.LastNdisStatus,
                    success ? L"success" : L"failure");
                break;
            }

            if (batch->Count == 0)
            {
                Sleep(1);
            }
        }
    }

    if (!accepted)
    {
        fwprintf(stderr, L"No lab frame was admitted.\n");
    }
    else if (!completed)
    {
        fwprintf(stderr, L"No matching completion observed; do not resend repeatedly.\n");
    }

    if (!Check(JpcapStopCapture(device), L"Stop capture"))
    {
        success = 0;
    }

    wprintf(L"NDIS success is not proof of delivery. Verify on the isolated receiving VM.\n");
    free(batch);
    return success && completed;
}

static int ParseNumber(const wchar_t* text, int base, unsigned minimum, unsigned maximum, unsigned* result)
{
    wchar_t* end;
    unsigned long value;

    if (*text == L'\0' || *text == L'-' || *text == L'+')
    {
        return 0;
    }
    errno = 0;
    value = wcstoul(text, &end, base);
    if (errno == ERANGE || *end != L'\0' || value < minimum || value > maximum)
    {
        return 0;
    }
    *result = (unsigned)value;
    return 1;
}

static int HexDigit(wchar_t value)
{
    if (value >= L'0' && value <= L'9')
    {
        return (int)(value - L'0');
    }
    if (value >= L'a' && value <= L'f')
    {
        return (int)(value - L'a') + 10;
    }
    if (value >= L'A' && value <= L'F')
    {
        return (int)(value - L'A') + 10;
    }
    return -1;
}

static int ParseMac(const wchar_t* text, uint8_t mac[6])
{
    uint32_t i;
    int hi;
    int lo;
    if (wcslen(text) != 17)
    {
        return 0;
    }

    for (i = 0; i < 6; ++i)
    {
        hi = HexDigit(text[i * 3]);
        lo = HexDigit(text[i * 3 + 1]);
        if (hi < 0 || lo < 0 || (i < 5 && text[i * 3 + 2] != L':'))
        {
            return 0;
        }
        mac[i] = (uint8_t)((hi << 4) | lo);
    }

    return 1;
}

static int ParseHexPayload(const wchar_t* text, uint8_t* bytes, unsigned* count)
{
    size_t length = wcslen(text);
    size_t i;
    int hi;
    int lo;
    if (length == 0 || (length % 2) != 0 || length > JPCAP_LAB_PAYLOAD_MAX * 2u)
    {
        return 0;
    }

    for (i = 0; i < length; i += 2)
    {
        hi = HexDigit(text[i]);
        lo = HexDigit(text[i + 1]);
        if (hi < 0 || lo < 0)
        {
            return 0;
        }
        bytes[i / 2] = (uint8_t)((hi << 4) | lo);
    }

    *count = (unsigned)(length / 2);
    return 1;
}

int wmain(int argc, wchar_t** argv)
{
    JPCAP_CLIENT* device = NULL;
    JPCAP_ADAPTER_LIST list;
    unsigned adapterId = 0;
    unsigned seconds = 10;
    unsigned etherType = JPCAP_ETHERCAT;
    uint8_t destination[6] = { 0 };
    uint8_t payload[JPCAP_LAB_PAYLOAD_MAX];
    unsigned payloadLength = 0;
    int mode = 0;
    int summary = 0;
    int success;

    if (argc >= 4 && wcscmp(argv[1], L"capture") == 0 && wcscmp(argv[argc - 1], L"--summary") == 0)
    {
        summary = 1;
        --argc;
    }

    if (argc == 2 && wcscmp(argv[1], L"list") == 0)
    {
        mode = 0;
    }
    else if (argc >= 3 && argc <= 5 && wcscmp(argv[1], L"capture") == 0 &&
        ParseNumber(argv[2], 10, 1, UINT32_MAX, &adapterId) &&
        (argc < 4 || ParseNumber(argv[3], 10, 1, 300, &seconds)) &&
        (argc < 5 || ParseNumber(argv[4], 16, 0, 0xFFFF, &etherType)))
    {
        mode = 1;
    }
    else if (argc == 4 && wcscmp(argv[1], L"probe") == 0 &&
        ParseNumber(argv[2], 10, 1, UINT32_MAX, &adapterId) && wcscmp(argv[3], L"--isolated") == 0)
    {
        mode = 2;
    }
    else if (argc == 7 && wcscmp(argv[1], L"send") == 0 &&
        ParseNumber(argv[2], 10, 1, UINT32_MAX, &adapterId) &&
        ParseMac(argv[3], destination) &&
        ParseNumber(argv[4], 16, JPCAP_LAB_TYPE_1, JPCAP_LAB_TYPE_2, &etherType) &&
        ParseHexPayload(argv[5], payload, &payloadLength) &&
        wcscmp(argv[6], L"--isolated") == 0)
    {
        mode = 3;
    }
    else
    {
        wprintf(L"JollyPcap 0.6 - Ethernet capture, lab TX and fixed EtherCAT status probe\n");
        wprintf(L"  JollyPcapTest.exe list\n");
        wprintf(L"  JollyPcapTest.exe capture <id> [seconds] [hex EtherType] [--summary]\n");
        wprintf(L"  Default: 10 seconds, EtherCAT 88A4.\n");
        wprintf(L"  JollyPcapTest.exe probe <id> --isolated\n");
        wprintf(L"  JollyPcapTest.exe send <id> <dest-MAC> <88B5|88B6> <hex-payload> --isolated\n");
        wprintf(L"  Send/probe only on an isolated test network; no production machinery.\n");
        return argc == 1 ? 0 : 2;
    }

    /* Restrict usage to an elevated test console. The driver also enforces
       its own device ACL, independent of this process. */
    if (!Check(JpcapOpen(&device), L"Open JollyPcap"))
    {
        return 1;
    }

    if (mode == 1)
    {
        success = Capture(device, adapterId, seconds, etherType, summary);
    }
    else if (mode == 2)
    {
        success = Probe(device, adapterId);
    }
    else if (mode == 3)
    {
        success = SendLab(device, adapterId, destination, etherType, payload, payloadLength);
    }
    else
    {
        success = GetAdapters(device, &list);
        if (success)
        {
            PrintAdapters(&list);
        }
    }
    JpcapClose(device);
    return success ? 0 : 1;
}
