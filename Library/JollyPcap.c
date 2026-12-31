#include <windows.h>
#include <winioctl.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "JollyPcap.h"
#include "../Shared/Ioctl.h"

struct JPCAP_CLIENT
{
    HANDLE Device;
};

static uint32_t Request(JPCAP_CLIENT* client, DWORD code, const void* input, DWORD inputBytes,
    void* output, DWORD outputBytes, DWORD* returned)
{
    if (client == NULL || returned == NULL)
    {
        return ERROR_INVALID_PARAMETER;
    }

    *returned = 0;
    if (!DeviceIoControl(client->Device, code, (LPVOID)input, inputBytes,
        output, outputBytes, returned, NULL))
    {
        return GetLastError();
    }

    return ERROR_SUCCESS;
}

uint32_t JpcapOpen(JPCAP_CLIENT** client)
{
    JPCAP_CLIENT* created;
    DWORD error;

    if (client == NULL)
    {
        return ERROR_INVALID_PARAMETER;
    }

    *client = NULL;
    created = (JPCAP_CLIENT*)calloc(1, sizeof(*created));
    if (created == NULL)
    {
        return ERROR_NOT_ENOUGH_MEMORY;
    }

    /* No sharing: the driver accepts one administrator client at a time. */
    created->Device = CreateFileW(L"\\\\.\\JollyPcap", GENERIC_READ | GENERIC_WRITE,
        0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (created->Device == INVALID_HANDLE_VALUE)
    {
        error = GetLastError();
        free(created);
        return error;
    }

    *client = created;
    return ERROR_SUCCESS;
}

void JpcapClose(JPCAP_CLIENT* client)
{
    if (client != NULL)
    {
        /* Driver cleanup ends capture. Pending originated sends remain owned
           by NDIS until the completion callback, not by this user process. */
        CloseHandle(client->Device);
        free(client);
    }
}

uint32_t JpcapListAdapters(JPCAP_CLIENT* client, JPCAP_ADAPTER_LIST* adapters)
{
    DWORD returned;
    uint32_t result;

    if (adapters == NULL)
    {
        return ERROR_INVALID_PARAMETER;
    }

    memset(adapters, 0, sizeof(*adapters));
    result = Request(client, JPCAP_IOCTL_LIST, NULL, 0, adapters, (DWORD)sizeof(*adapters), &returned);
    if (result != ERROR_SUCCESS)
    {
        return result;
    }

    if (returned != sizeof(*adapters) || adapters->Version != JPCAP_VERSION ||
        adapters->Count > JPCAP_MAX_ADAPTERS || adapters->Total < adapters->Count)
    {
        return ERROR_INVALID_DATA;
    }

    return ERROR_SUCCESS;
}

uint32_t JpcapStartCapture(JPCAP_CLIENT* client, uint32_t adapterId, uint32_t etherType)
{
    JPCAP_CONFIG config = { JPCAP_VERSION, adapterId, etherType };
    DWORD returned;

    if (adapterId == 0 || etherType > 0xFFFFu)
    {
        return ERROR_INVALID_PARAMETER;
    }

    return Request(client, JPCAP_IOCTL_START, &config, (DWORD)sizeof(config), NULL, 0, &returned);
}

uint32_t JpcapStopCapture(JPCAP_CLIENT* client)
{
    DWORD returned;
    return Request(client, JPCAP_IOCTL_STOP, NULL, 0, NULL, 0, &returned);
}

uint32_t JpcapReadCapture(JPCAP_CLIENT* client, JPCAP_BATCH* batch)
{
    DWORD returned;
    uint32_t result;
    uint32_t i;

    if (batch == NULL)
    {
        return ERROR_INVALID_PARAMETER;
    }

    /* The driver returns only initialized records; validate the returned size. */
    memset(batch, 0, offsetof(JPCAP_BATCH, Frames));
    result = Request(client, JPCAP_IOCTL_READ, NULL, 0, batch, (DWORD)sizeof(*batch), &returned);
    if (result != ERROR_SUCCESS)
    {
        return result;
    }

    if (returned < offsetof(JPCAP_BATCH, Frames) || batch->Version != JPCAP_VERSION ||
        batch->Count > JPCAP_BATCH_SIZE || batch->Active > 1 || batch->Reserved != 0 ||
        returned != offsetof(JPCAP_BATCH, Frames) + batch->Count * sizeof(JPCAP_FRAME))
    {
        return ERROR_INVALID_DATA;
    }

    for (i = 0; i < batch->Count; ++i)
    {
        const JPCAP_FRAME* frame = &batch->Frames[i];
        if (frame->AdapterId == 0 || (frame->Direction != JPCAP_RX && frame->Direction != JPCAP_TX) ||
            frame->CapturedLength < 14 || frame->CapturedLength > JPCAP_FRAME_SIZE || frame->CapturedLength > frame->OriginalLength)
        {
            return ERROR_INVALID_DATA;
        }
    }

    return ERROR_SUCCESS;
}

uint32_t JpcapSendStatusProbe(JPCAP_CLIENT* client, uint32_t adapterId, uint8_t index)
{
    JPCAP_PROBE_REQUEST probe = { JPCAP_VERSION, adapterId, index, 0 };
    DWORD returned;

    /* The driver builds only the fixed read-only EtherCAT probe. No arbitrary
       data buffer or write command crosses this interface. */
    if (adapterId == 0)
    {
        return ERROR_INVALID_PARAMETER;
    }

    return Request(client, JPCAP_IOCTL_PROBE, &probe, (DWORD)sizeof(probe), NULL, 0, &returned);
}

uint32_t JpcapSendLabFrame(JPCAP_CLIENT* client, uint32_t adapterId, const uint8_t destination[6],
    uint32_t etherType, const uint8_t* payload, uint32_t payloadLength, uint32_t flags)
{
    JPCAP_LAB_REQUEST request;
    DWORD returned;

    if (adapterId == 0 || destination == NULL || payload == NULL ||
        (etherType != JPCAP_LAB_TYPE_1 && etherType != JPCAP_LAB_TYPE_2) ||
        payloadLength == 0 || payloadLength > JPCAP_LAB_PAYLOAD_MAX || flags != JPCAP_TX_ISOLATED)
    {
        return ERROR_INVALID_PARAMETER;
    }

    memset(&request, 0, sizeof(request));
    request.Version = JPCAP_VERSION;
    request.AdapterId = adapterId;
    request.EtherType = etherType;
    request.PayloadLength = payloadLength;
    request.Flags = flags;
    memcpy(request.Destination, destination, sizeof(request.Destination));
    memcpy(request.Payload, payload, payloadLength);

    /* Success means admitted to NDIS, not delivered to another adapter. */
    return Request(client, JPCAP_IOCTL_SEND_LAB, &request, (DWORD)sizeof(request), NULL, 0, &returned);
}

uint32_t JpcapGetTxStatus(JPCAP_CLIENT* client, uint32_t adapterId, JPCAP_TX_STATUS* status)
{
    JPCAP_TX_QUERY query = { JPCAP_VERSION, adapterId };
    DWORD returned;
    uint32_t result;

    if (adapterId == 0 || status == NULL)
    {
        return ERROR_INVALID_PARAMETER;
    }

    memset(status, 0, sizeof(*status));
    result = Request(client, JPCAP_IOCTL_TX_STATUS, &query, (DWORD)sizeof(query), status, (DWORD)sizeof(*status), &returned);
    if (result != ERROR_SUCCESS)
    {
        return result;
    }

    if (returned != sizeof(*status) || status->Version != JPCAP_VERSION || status->AdapterId != adapterId ||
        status->Pending > 1 || status->Completed > status->Submitted || status->Succeeded > status->Completed)
    {
        return ERROR_INVALID_DATA;
    }

    return ERROR_SUCCESS;
}
