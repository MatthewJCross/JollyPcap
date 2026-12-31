#include <ntddk.h>
#include <ndis.h>
#include "../Shared/Protocol.h"
#include "../Shared/Ioctl.h"
#include "../Shared/CaptureBuffer.h"
#include "../Shared/EtherCatProbe.h"
#include "../Shared/LabFrame.h"

/* _Use_decl_annotations_ is a Microsoft SAL(Source Annotation Language) macro used in C / C++, particularly in Windows driver development(WDK). */
/* It tells Microsoft's static code analyser to reuse the annotations from a function's previous declaration rather than requiring them to be repeated in its implementation. */

/* An optional NDIS filter that observes original Ethernet frames unchanged. Originated traffic is limited to the fixed read-only probe and explicit lab frames. */
#define JPCAP_POOL_TAG 'aPcJ'
#define JPCAP_TX_INTERVAL_100NS 10000000ULL

typedef struct JPCAP_FILTER
{
    LIST_ENTRY Link;
    NDIS_HANDLE Handle;
    JPCAP_ADAPTER Adapter;

    /* These resources belong to this filter instance. The buffer and MDL stay allocated until detach. A fresh NBL is allocated for each originated send. */
    NDIS_HANDLE TxPool;
    PMDL TxMdl;
    PNET_BUFFER_LIST TxNbl;
    KEVENT TxIdle;
    UCHAR TxData[JPCAP_LAB_FRAME_MAX];
    ULONGLONG LastSubmit100ns;
    ULONGLONG Submitted;
    ULONGLONG Completed;
    ULONGLONG Succeeded;
    NDIS_STATUS LastNdisStatus;
} JPCAP_FILTER;

/* All capture state is protected by one spin lock. This code must be nonpageable because NDIS can deliver packets at DISPATCH_LEVEL. */
static KSPIN_LOCK gLock;

/* This passive-level mutex serializes send submission against pause/detach. Never hold the spin lock when acquiring the mutex or calling NDIS send. */
static KMUTEX gSubmitMutex;
static LIST_ENTRY gAdapters;
static NDIS_HANDLE gFilterDriver;
static NDIS_HANDLE gDevice;
static PFILE_OBJECT gOwner;
static ULONG gNextId;
static ULONG gSelectedId;
static ULONG gEtherType;
static ULONGLONG gGeneration;
/* Nonpaged storage allocated once at load, never on the packet path. */
static JPCAP_RING* gRing;

/* Role declarations supply WDK SAL contracts. _Use_decl_annotations_
   applies those contracts to the definitions for static analysis. */
DRIVER_INITIALIZE DriverEntry;
static DRIVER_UNLOAD JpcapUnload;
static DRIVER_DISPATCH JpcapDispatch;
static FILTER_ATTACH JpcapAttach;
static FILTER_DETACH JpcapDetach;
static FILTER_RESTART JpcapRestart;
static FILTER_PAUSE JpcapPause;
static FILTER_SEND_NET_BUFFER_LISTS JpcapSend;
static FILTER_SEND_NET_BUFFER_LISTS_COMPLETE JpcapSendComplete;
static FILTER_RECEIVE_NET_BUFFER_LISTS JpcapReceive;
static FILTER_RETURN_NET_BUFFER_LISTS JpcapReturn;

/* Stops capture, invalidates in-flight snapshots and clears the capture ring; gLock must be held. */
static void StopCaptureLocked(void)
{
    /* In-flight callbacks will discard their snapshot when generation changes. */
    gSelectedId = 0;
    ++gGeneration;
    JpcapRingReset(gRing);
}

/* Releases the adapter transmit MDL and buffer-list pool after outstanding sends have completed. */
static void ReleaseTxResources(JPCAP_FILTER* filter)
{
    /* Pause must have drained our originated NBL before these are freed. */
    NT_ASSERT(filter->TxNbl == NULL);

    if (filter->TxMdl != NULL)
    {
        IoFreeMdl(filter->TxMdl);
        filter->TxMdl = NULL;
    }

    if (filter->TxPool != NULL)
    {
        NdisFreeNetBufferListPool(filter->TxPool);
        filter->TxPool = NULL;
    }

    filter->Adapter.TxAvailable = 0;
}

/* Initialises per-adapter transmit resources and enables transmission when allocation succeeds. */
static void InitTxResources(JPCAP_FILTER* filter, PNDIS_FILTER_ATTACH_PARAMETERS parameters)
{
    NET_BUFFER_LIST_POOL_PARAMETERS pool = { 0 };

    /* The event starts signalled because no NDIS send owns the buffer yet. */
    KeInitializeEvent(&filter->TxIdle, NotificationEvent, TRUE);
    filter->LastNdisStatus = NDIS_STATUS_SUCCESS;

    if (parameters->MacAddressLength != 6)
    {
        return;
    }

    RtlCopyMemory(filter->Adapter.Mac, parameters->CurrentMacAddress, 6);
    if (!JpcapIsUnicastMac(filter->Adapter.Mac))
    {
        return;
    }

    /* NDIS allocates the NBL and its NB; our fixed nonpaged data buffer has
       its own MDL. Do not construct NET_BUFFER structures ourselves. */
    RtlZeroMemory(&pool, sizeof(pool));
    pool.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    pool.Header.Revision = NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
    pool.Header.Size = (USHORT)sizeof(pool);
    pool.ProtocolId = NDIS_PROTOCOL_ID_DEFAULT;
    pool.fAllocateNetBuffer = TRUE;
    pool.PoolTag = JPCAP_POOL_TAG;
    pool.DataSize = 0;
    filter->TxPool = NdisAllocateNetBufferListPool(filter->Handle, &pool);
    if (filter->TxPool == NULL)
    {
        return;
    }

    filter->TxMdl = IoAllocateMdl(filter->TxData, (ULONG)sizeof(filter->TxData), FALSE, FALSE, NULL);
    if (filter->TxMdl == NULL)
    {
        ReleaseTxResources(filter);
        return;
    }

    MmBuildMdlForNonPagedPool(filter->TxMdl);
    filter->Adapter.TxAvailable = 1;
}

/* Creates and registers a filter context for an Ethernet adapter, then adds it to the adapter list. */
_Use_decl_annotations_
static NDIS_STATUS JpcapAttach(NDIS_HANDLE filterHandle, NDIS_HANDLE driverContext, PNDIS_FILTER_ATTACH_PARAMETERS parameters)
{
    JPCAP_FILTER* filter = NULL;
    NDIS_FILTER_ATTRIBUTES attributes = { 0 };
    NDIS_STATUS status = NDIS_STATUS_SUCCESS;
    KIRQL oldIrql = PASSIVE_LEVEL;
    USHORT nameBytes = 0;

    UNREFERENCED_PARAMETER(driverContext);

    /* Limit the first version to adapters presenting Ethernet frames. */
    if (parameters->MiniportMediaType != NdisMedium802_3)
    {
        return NDIS_STATUS_NOT_SUPPORTED;
    }

    filter = (JPCAP_FILTER*)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*filter), JPCAP_POOL_TAG);
    if (filter == NULL)
    {
        return NDIS_STATUS_RESOURCES;
    }

    filter->Handle = filterHandle;
    filter->Adapter.IfIndex = parameters->BaseMiniportIfIndex;
    if (parameters->BaseMiniportInstanceName != NULL && parameters->BaseMiniportInstanceName->Buffer != NULL)
    {
        nameBytes = parameters->BaseMiniportInstanceName->Length;
        if (nameBytes > sizeof(filter->Adapter.Name) - sizeof(WCHAR))
        {
            nameBytes = (USHORT)(sizeof(filter->Adapter.Name) - sizeof(WCHAR));
        }

        RtlCopyMemory(filter->Adapter.Name, parameters->BaseMiniportInstanceName->Buffer, nameBytes);
    }

    /* Allocation failure disables only probe transmission. Capture still works. */
    InitTxResources(filter, parameters);

    /* Give NDIS our context; it supplies this pointer to future callbacks. */
    RtlZeroMemory(&attributes, sizeof(attributes));
    attributes.Header.Type = NDIS_OBJECT_TYPE_FILTER_ATTRIBUTES;
    attributes.Header.Revision = NDIS_FILTER_ATTRIBUTES_REVISION_1;
    attributes.Header.Size = (USHORT)NDIS_SIZEOF_FILTER_ATTRIBUTES_REVISION_1;
    status = NdisFSetAttributes(filterHandle, filter, &attributes);
    if (status != NDIS_STATUS_SUCCESS)
    {
        ReleaseTxResources(filter);
        ExFreePoolWithTag(filter, JPCAP_POOL_TAG);
        return status;
    }

    KeAcquireSpinLock(&gLock, &oldIrql);
    filter->Adapter.Id = ++gNextId;
    InsertTailList(&gAdapters, &filter->Link);
    KeReleaseSpinLock(&gLock, oldIrql);
    return NDIS_STATUS_SUCCESS;
}

/* Stops capture on the detached adapter, removes its context and releases its resources. */
_Use_decl_annotations_
static VOID JpcapDetach(NDIS_HANDLE context)
{
    JPCAP_FILTER* filter = (JPCAP_FILTER*)context;
    KIRQL oldIrql = PASSIVE_LEVEL;

    /* NDIS has already paused the module and drained its originated sends. The mutex also excludes a user IOCTL using this context. */
    (void)KeWaitForSingleObject(&gSubmitMutex, Executive, KernelMode, FALSE, NULL);
    KeAcquireSpinLock(&gLock, &oldIrql);
    if (gSelectedId == filter->Adapter.Id)
    {
        StopCaptureLocked();
    }

    RemoveEntryList(&filter->Link);
    KeReleaseSpinLock(&gLock, oldIrql);
    ReleaseTxResources(filter);
    ExFreePoolWithTag(filter, JPCAP_POOL_TAG);
    KeReleaseMutex(&gSubmitMutex, FALSE);
}

/* Marks an attached adapter as running so normal packet processing can resume. */
_Use_decl_annotations_
static NDIS_STATUS JpcapRestart(NDIS_HANDLE context, PNDIS_FILTER_RESTART_PARAMETERS parameters)
{
    JPCAP_FILTER* filter = (JPCAP_FILTER*)context;
    KIRQL oldIrql = PASSIVE_LEVEL;
    UNREFERENCED_PARAMETER(parameters);

    KeAcquireSpinLock(&gLock, &oldIrql);
    filter->Adapter.Running = 1;
    KeReleaseSpinLock(&gLock, oldIrql);
    return NDIS_STATUS_SUCCESS;
}

/* Stops capture and prevents further sends on the adapter while waiting for outstanding originated sends to complete. */
_Use_decl_annotations_
static NDIS_STATUS JpcapPause(NDIS_HANDLE context, PNDIS_FILTER_PAUSE_PARAMETERS parameters)
{
    JPCAP_FILTER* filter = (JPCAP_FILTER*)context;
    KIRQL oldIrql = PASSIVE_LEVEL;
    UNREFERENCED_PARAMETER(parameters);

    /* Close the send admission gate. An already-admitted NBL is still owned by NDIS until its completion callback signals TxIdle. */
    (void)KeWaitForSingleObject(&gSubmitMutex, Executive, KernelMode, FALSE, NULL);
    KeAcquireSpinLock(&gLock, &oldIrql);
    filter->Adapter.Running = 0;
    if (gSelectedId == filter->Adapter.Id)
    {
        StopCaptureLocked();
    }

    KeReleaseSpinLock(&gLock, oldIrql);
    KeReleaseMutex(&gSubmitMutex, FALSE);

    /* No lock is held while waiting. NDIS must return every originated NBL before our pause can finish and detach can release its backing memory. */
    (void)KeWaitForSingleObject(&filter->TxIdle, Executive, KernelMode, FALSE, NULL);
    return NDIS_STATUS_SUCCESS;
}

/* Copies matching Ethernet frames into the capture ring without modifying or retaining the original NDIS buffers. */
static void Capture(JPCAP_FILTER* filter, PNET_BUFFER_LIST lists, ULONG direction)
{
    KIRQL oldIrql = PASSIVE_LEVEL;
    ULONGLONG generation = 0;
    ULONG type = 0;
    PNET_BUFFER_LIST nbl = NULL;
    PNET_BUFFER nb = NULL;
    UCHAR header[14] = { 0 };
    PUCHAR data = NULL;
    LARGE_INTEGER timestamp = { 0 };

    /* Take a quick snapshot of the settings. No work when capture is closed. */
    KeAcquireSpinLock(&gLock, &oldIrql);
    if (gSelectedId != filter->Adapter.Id || filter->Adapter.Running == 0)
    {
        KeReleaseSpinLock(&gLock, oldIrql);
        return;
    }
    generation = gGeneration;
    type = gEtherType;
    KeReleaseSpinLock(&gLock, oldIrql);

    for (nbl = lists; nbl != NULL; nbl = NET_BUFFER_LIST_NEXT_NBL(nbl))
    {
        for (nb = NET_BUFFER_LIST_FIRST_NB(nbl); nb != NULL; nb = NET_BUFFER_NEXT_NB(nb))
        {
            if (NET_BUFFER_DATA_LENGTH(nb) < sizeof(header))
            {
                continue;
            }

            /* NDIS buffers may span several MDLs. NdisGetDataBuffer handles both contiguous buffers and copying into our temporary storage. */
            data = (PUCHAR)NdisGetDataBuffer(nb, (ULONG)sizeof(header), header, 1, 0);
            if (data == NULL || !JpcapMatchesEtherType(data, (uint32_t)sizeof(header), type))
            {
                continue;
            }

            JPCAP_FRAME record = { 0 };
            record.AdapterId = filter->Adapter.Id;
            record.Direction = direction;
            record.OriginalLength = NET_BUFFER_DATA_LENGTH(nb);
            record.CapturedLength = min(record.OriginalLength, JPCAP_FRAME_SIZE);
            data = (PUCHAR)NdisGetDataBuffer(nb, record.CapturedLength, record.Data, 1, 0);
            if (data == NULL)
            {
                continue;
            }

            if (data != record.Data)
            {
                RtlCopyMemory(record.Data, data, record.CapturedLength);
            }

            KeQuerySystemTimePrecise(&timestamp);
            record.Timestamp100ns = (uint64_t)timestamp.QuadPart;

            /* Do not enqueue into a newer session if capture stopped while copying. A full buffer drops the copy, not the real packet. */
            KeAcquireSpinLock(&gLock, &oldIrql);
            if (gGeneration != generation || gSelectedId != filter->Adapter.Id)
            {
                KeReleaseSpinLock(&gLock, oldIrql);
                return;
            }

            (void)JpcapRingPush(gRing, &record);
            KeReleaseSpinLock(&gLock, oldIrql);
        }
    }
}

/* Captures outgoing frames and forwards them to NDIS, or completes them as paused when the adapter is not running. */
_Use_decl_annotations_
static VOID JpcapSend(NDIS_HANDLE context, PNET_BUFFER_LIST lists, NDIS_PORT_NUMBER port, ULONG flags)
{
    JPCAP_FILTER* filter = (JPCAP_FILTER*)context;
    KIRQL oldIrql = PASSIVE_LEVEL;
    BOOLEAN running = FALSE;
    PNET_BUFFER_LIST nbl = NULL;
    ULONG completeFlags = 0;

    KeAcquireSpinLock(&gLock, &oldIrql);
    running = (BOOLEAN)(filter->Adapter.Running != 0);
    KeReleaseSpinLock(&gLock, oldIrql);
    if (!running)
    {
        /* Follow the NDIS pause contract rather than sending while paused. */
        for (nbl = lists; nbl != NULL; nbl = NET_BUFFER_LIST_NEXT_NBL(nbl))
        {
            NET_BUFFER_LIST_STATUS(nbl) = NDIS_STATUS_PAUSED;
        }
        if (NDIS_TEST_SEND_AT_DISPATCH_LEVEL(flags))
        {
            completeFlags = NDIS_SEND_COMPLETE_FLAGS_DISPATCH_LEVEL;
        }
        NdisFSendNetBufferListsComplete(filter->Handle, lists, completeFlags);
        return;
    }

    Capture(filter, lists, JPCAP_TX);
    NdisFSendNetBufferLists(filter->Handle, lists, port, flags);
}

/* Returns completed external sends and releases originated buffer lists, updating transmit statistics and the idle event. */
_Use_decl_annotations_
static VOID JpcapSendComplete(NDIS_HANDLE context, PNET_BUFFER_LIST lists, ULONG flags)
{
    JPCAP_FILTER* filter = (JPCAP_FILTER*)context;
    PNET_BUFFER_LIST current = NULL;
    PNET_BUFFER_LIST next = NULL;
    PNET_BUFFER_LIST foreignHead = NULL;
    PNET_BUFFER_LIST foreignTail = NULL;
    PNET_BUFFER_LIST owned = NULL;
    NDIS_STATUS result = NDIS_STATUS_SUCCESS;
    KIRQL oldIrql = PASSIVE_LEVEL;

    /* NDIS can return a mixed completion list. Only our own originated NBL is freed here. All other completed sends must be returned to their originator. */
    for (current = lists; current != NULL; current = next)
    {
        next = NET_BUFFER_LIST_NEXT_NBL(current);
        NET_BUFFER_LIST_NEXT_NBL(current) = NULL;

        if (current->SourceHandle == filter->Handle)
        {
            NT_ASSERT(owned == NULL);
            owned = current;
        }
        else
        {
            if (foreignTail == NULL)
            {
                foreignHead = current;
            }
            else
            {
                NET_BUFFER_LIST_NEXT_NBL(foreignTail) = current;
            }

            foreignTail = current;
        }
    }

    if (foreignHead != NULL)
    {
        NdisFSendNetBufferListsComplete(filter->Handle, foreignHead, flags);
    }

    if (owned != NULL)
    {
        result = NET_BUFFER_LIST_STATUS(owned);
        NT_ASSERT(owned == filter->TxNbl);
        NdisFreeNetBufferList(owned);

        /* The NBL/NB returned, so the same MDL and data bytes are reusable. Signal idle under the lock so a new submission cannot race reset. */
        KeAcquireSpinLock(&gLock, &oldIrql);
        filter->TxNbl = NULL;
        filter->LastNdisStatus = result;
        ++filter->Completed;
        if (result == NDIS_STATUS_SUCCESS)
        {
            ++filter->Succeeded;
        }

        KeSetEvent(&filter->TxIdle, IO_NO_INCREMENT, FALSE);
        KeReleaseSpinLock(&gLock, oldIrql);
    }
}

/* Captures incoming frames and forwards the original receive indication to the upper network stack. */
_Use_decl_annotations_
static VOID JpcapReceive(NDIS_HANDLE context, PNET_BUFFER_LIST lists, NDIS_PORT_NUMBER port, ULONG numberOfLists, ULONG flags)
{
    JPCAP_FILTER* filter = (JPCAP_FILTER*)context;
    Capture(filter, lists, JPCAP_RX);

    /* In particular, preserve the RESOURCES flag and never retain the NBL. */
    NdisFIndicateReceiveNetBufferLists(filter->Handle, lists, port, numberOfLists, flags);
}

/* Returns received NDIS buffer lists to the lower network stack. */
_Use_decl_annotations_
static VOID JpcapReturn(NDIS_HANDLE context, PNET_BUFFER_LIST lists, ULONG flags)
{
    JPCAP_FILTER* filter = (JPCAP_FILTER*)context;
    NdisFReturnNetBufferLists(filter->Handle, lists, flags);
}

/* gLock must be held. IDs are unique for the filter instance lifetime. */
/* Finds an attached adapter by its driver-assigned ID, or returns NULL if it does not exist. */
static JPCAP_FILTER* FindAdapterLocked(uint32_t id)
{
    PLIST_ENTRY entry = NULL;
    JPCAP_FILTER* filter = NULL;

    for (entry = gAdapters.Flink; entry != &gAdapters; entry = entry->Flink)
    {
        filter = CONTAINING_RECORD(entry, JPCAP_FILTER, Link);
        if (filter->Adapter.Id == id)
        {
            return filter;
        }
    }

    return NULL;
}

/* This function is called from the user-mode IOCTL, not from the packet path. It must start at PASSIVE_LEVEL and never block on send completion. */
/* Validates transmit admission, constructs an approved diagnostic frame and submits it asynchronously to NDIS. */
static NTSTATUS SubmitFrame(PFILE_OBJECT file, uint32_t adapterId, uint32_t etherType, const JPCAP_PROBE_REQUEST* probe, const JPCAP_LAB_REQUEST* lab)
{
    JPCAP_FILTER* filter = NULL;
    PNET_BUFFER_LIST nbl = NULL;
    NTSTATUS status = STATUS_SUCCESS;
    KIRQL oldIrql = PASSIVE_LEVEL;
    ULONGLONG now = 0;
    ULONGLONG generation = 0;

    ULONG frameLength = 0;

    if (KeGetCurrentIrql() != PASSIVE_LEVEL || (probe == NULL && lab == NULL) || (probe != NULL && lab != NULL))
    {
        return STATUS_INVALID_PARAMETER;
    }

    /* Keep the selected filter alive and exclude pause through NDIS submission. */
    (void)KeWaitForSingleObject(&gSubmitMutex, Executive, KernelMode, FALSE, NULL);
    KeAcquireSpinLock(&gLock, &oldIrql);
    filter = FindAdapterLocked(adapterId);
    now = KeQueryInterruptTime();
    generation = gGeneration;

    if (file == NULL || gOwner != file)
    {
        status = STATUS_ACCESS_DENIED;
    }
    else if (filter == NULL || filter->Adapter.Running == 0 || gSelectedId != adapterId || (gEtherType != 0 && gEtherType != etherType))
    {
        status = STATUS_DEVICE_NOT_READY;
    }
    else if (filter->Adapter.TxAvailable == 0)
    {
        status = STATUS_NOT_SUPPORTED;
    }
    else if (filter->TxNbl != NULL || (filter->Submitted != 0 && now - filter->LastSubmit100ns < JPCAP_TX_INTERVAL_100NS))
    {
        /* One outstanding send and at most one per second per instance (shared by both operations). */
        status = STATUS_DEVICE_BUSY;
    }

    KeReleaseSpinLock(&gLock, oldIrql);
    if (!NT_SUCCESS(status))
    {
        KeReleaseMutex(&gSubmitMutex, FALSE);
        return status;
    }

    /* Use a single preallocated nonpaged frame and MDL. Admission above guarantees NDIS is not still using it. Lab frames never carry EtherCAT. */
    if (probe != NULL)
    {
        frameLength = JpcapBuildEtherCatProbe(filter->TxData, filter->Adapter.Mac, (uint8_t)probe->Index) ? JPCAP_PROBE_FRAME_SIZE : 0;
    }
    else
    {
        frameLength = JpcapBuildLabFrame(filter->TxData, (uint32_t)sizeof(filter->TxData), filter->Adapter.Mac, lab);
    }

    if (frameLength == 0)
    {
        KeReleaseMutex(&gSubmitMutex, FALSE);
        return STATUS_INVALID_PARAMETER;
    }

    nbl = NdisAllocateNetBufferAndNetBufferList(filter->TxPool, 0, 0, filter->TxMdl, 0, frameLength);
    if (nbl == NULL)
    {
        KeReleaseMutex(&gSubmitMutex, FALSE);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    nbl->SourceHandle = filter->Handle;
    NET_BUFFER_LIST_NEXT_NBL(nbl) = NULL;

    /* Recheck the session in case a different thread stopped capture or closed its handle while we allocated the NBL. */
    KeAcquireSpinLock(&gLock, &oldIrql);
    if (gOwner != file || gGeneration != generation || gSelectedId != filter->Adapter.Id || filter->Adapter.Running == 0)
    {
        KeReleaseSpinLock(&gLock, oldIrql);
        NdisFreeNetBufferList(nbl);
        KeReleaseMutex(&gSubmitMutex, FALSE);
        return STATUS_DEVICE_NOT_READY;
    }

    filter->TxNbl = nbl;
    filter->LastSubmit100ns = KeQueryInterruptTime();
    filter->LastNdisStatus = NDIS_STATUS_PENDING;
    ++filter->Submitted;
    KeClearEvent(&filter->TxIdle);
    KeReleaseSpinLock(&gLock, oldIrql);

    /* Record the local submission, then give ownership to NDIS. The callback may run immediately, so the NBL must not be accessed after this call. */
    Capture(filter, nbl, JPCAP_TX);
    NdisFSendNetBufferLists(filter->Handle, nbl, NDIS_DEFAULT_PORT_NUMBER, 0);
    KeReleaseMutex(&gSubmitMutex, FALSE);
    return STATUS_SUCCESS;
}

/* Validates a read-only EtherCAT probe request and passes it to the shared transmit routine. */
static NTSTATUS SubmitProbe(PFILE_OBJECT file, const JPCAP_PROBE_REQUEST* request)
{
    if (request->Version != JPCAP_VERSION || request->AdapterId == 0 || request->Index > 255 || request->Reserved != 0)
    {
        return STATUS_INVALID_PARAMETER;
    }

    return SubmitFrame(file, request->AdapterId, JPCAP_ETHERCAT, request, NULL);
}

/* Validates an experimental Ethernet lab-frame request before passing it to the shared transmit routine. */
static NTSTATUS SubmitLab(PFILE_OBJECT file, const JPCAP_LAB_REQUEST* request)
{
    if (!JpcapValidateLabRequest(request))
    {
        return STATUS_INVALID_PARAMETER;
    }

    return SubmitFrame(file, request->AdapterId, request->EtherType, NULL, request);
}

/* Sets the IRP completion status and byte count, then completes the request. */
static NTSTATUS CompleteIrp(PIRP irp, NTSTATUS status, ULONG_PTR bytes)
{
    irp->IoStatus.Status = status;
    irp->IoStatus.Information = bytes;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

/* Manages client ownership and handles adapter, capture and diagnostic IOCTL requests. */
_Use_decl_annotations_
static NTSTATUS JpcapDispatch(PDEVICE_OBJECT device, PIRP irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    PFILE_OBJECT file = stack->FileObject;
    PVOID buffer = irp->AssociatedIrp.SystemBuffer;
    KIRQL oldIrql = PASSIVE_LEVEL;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR bytes = 0;
    ULONG input = 0;
    ULONG output = 0;
    PLIST_ENTRY entry = NULL;
    JPCAP_FILTER* filter = NULL;
    JPCAP_ADAPTER_LIST* adapters = NULL;
    JPCAP_CONFIG config = { 0 };
    JPCAP_BATCH* batch = NULL;
    JPCAP_TX_QUERY txQuery = { 0 };
    JPCAP_TX_STATUS* txStatus = NULL;

    UNREFERENCED_PARAMETER(device);

    /* Originated sends require a passive-level gate, so dispatch them before the normal spin-locked IOCTL switch. METHOD_BUFFERED validates the storage. */
    if (stack->MajorFunction == IRP_MJ_DEVICE_CONTROL && stack->Parameters.DeviceIoControl.IoControlCode == JPCAP_IOCTL_PROBE)
    {
        if (stack->Parameters.DeviceIoControl.InputBufferLength != sizeof(JPCAP_PROBE_REQUEST) || buffer == NULL)
        {
            return CompleteIrp(irp, STATUS_INVALID_PARAMETER, 0);
        }

        status = SubmitProbe(file, (const JPCAP_PROBE_REQUEST*)buffer);
        return CompleteIrp(irp, status, 0);
    }

    if (stack->MajorFunction == IRP_MJ_DEVICE_CONTROL && stack->Parameters.DeviceIoControl.IoControlCode == JPCAP_IOCTL_SEND_LAB)
    {
        if (stack->Parameters.DeviceIoControl.InputBufferLength != sizeof(JPCAP_LAB_REQUEST) || buffer == NULL)
        {
            return CompleteIrp(irp, STATUS_INVALID_PARAMETER, 0);
        }

        status = SubmitLab(file, (const JPCAP_LAB_REQUEST*)buffer);
        return CompleteIrp(irp, status, 0);
    }

    /* Only one administrator client may own a capture session. Cleanup (including a client crash) automatically stops and clears capture. */
    KeAcquireSpinLock(&gLock, &oldIrql);
    switch (stack->MajorFunction)
    {
    case IRP_MJ_CREATE:
        status = STATUS_DEVICE_BUSY;
        if (gOwner == NULL)
        {
            gOwner = file;
            status = STATUS_SUCCESS;
        }
        break;

    case IRP_MJ_CLOSE:
    case IRP_MJ_CLEANUP:
        if (gOwner == file)
        {
            StopCaptureLocked();
            gOwner = NULL;
        }
        status = STATUS_SUCCESS;
        break;

    case IRP_MJ_DEVICE_CONTROL:
        if (gOwner != file || file == NULL)
        {
            status = STATUS_ACCESS_DENIED;
            break;
        }

        input = stack->Parameters.DeviceIoControl.InputBufferLength;
        output = stack->Parameters.DeviceIoControl.OutputBufferLength;
        switch (stack->Parameters.DeviceIoControl.IoControlCode)
        {
        case JPCAP_IOCTL_LIST:
            if (output < sizeof(JPCAP_ADAPTER_LIST))
            {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }

            adapters = (JPCAP_ADAPTER_LIST*)buffer;
            RtlZeroMemory(adapters, sizeof(*adapters));
            adapters->Version = JPCAP_VERSION;
            for (entry = gAdapters.Flink; entry != &gAdapters; entry = entry->Flink)
            {
                filter = CONTAINING_RECORD(entry, JPCAP_FILTER, Link);
                if (adapters->Count < JPCAP_MAX_ADAPTERS)
                {
                    adapters->Adapters[adapters->Count++] = filter->Adapter;
                }
                ++adapters->Total;
            }

            bytes = sizeof(*adapters);
            status = STATUS_SUCCESS;
            break;

        case JPCAP_IOCTL_START:
            if (input != sizeof(config))
            {
                status = STATUS_INVALID_PARAMETER;
                break;
            }

            config = *(JPCAP_CONFIG*)buffer;
            if (config.Version != JPCAP_VERSION || config.EtherType > 0xFFFFu || config.AdapterId == 0)
            {
                status = STATUS_INVALID_PARAMETER;
                break;
            }

            status = STATUS_DEVICE_NOT_READY;
            for (entry = gAdapters.Flink; entry != &gAdapters; entry = entry->Flink)
            {
                filter = CONTAINING_RECORD(entry, JPCAP_FILTER, Link);
                if (filter->Adapter.Id == config.AdapterId && filter->Adapter.Running)
                {
                    StopCaptureLocked();
                    gSelectedId = config.AdapterId;
                    gEtherType = config.EtherType;
                    status = STATUS_SUCCESS;
                    break;
                }
            }
            break;

        case JPCAP_IOCTL_STOP:
            StopCaptureLocked();
            status = STATUS_SUCCESS;
            break;

        case JPCAP_IOCTL_TX_STATUS:
            if (input != sizeof(txQuery) || output < sizeof(JPCAP_TX_STATUS))
            {
                status = STATUS_INVALID_PARAMETER;
                break;
            }

            /* Buffered input and output share the same memory. */
            txQuery = *(JPCAP_TX_QUERY*)buffer;
            if (txQuery.Version != JPCAP_VERSION || txQuery.AdapterId == 0)
            {
                status = STATUS_INVALID_PARAMETER;
                break;
            }

            filter = FindAdapterLocked(txQuery.AdapterId);
            if (filter == NULL)
            {
                status = STATUS_NOT_FOUND;
                break;
            }

            txStatus = (JPCAP_TX_STATUS*)buffer;
            RtlZeroMemory(txStatus, sizeof(*txStatus));
            txStatus->Version = JPCAP_VERSION;
            txStatus->AdapterId = filter->Adapter.Id;
            txStatus->Pending = filter->TxNbl != NULL;
            txStatus->LastNdisStatus = (uint32_t)filter->LastNdisStatus;
            txStatus->Submitted = filter->Submitted;
            txStatus->Completed = filter->Completed;
            txStatus->Succeeded = filter->Succeeded;
            bytes = sizeof(*txStatus);
            status = STATUS_SUCCESS;
            break;

        case JPCAP_IOCTL_READ:
            if (output < sizeof(JPCAP_BATCH))
            {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            batch = (JPCAP_BATCH*)buffer;
            batch->Version = JPCAP_VERSION;
            batch->Active = (gSelectedId != 0);
            batch->Reserved = 0;
            batch->Dropped = gRing->Dropped;
            batch->Count = JpcapRingRead(gRing, batch->Frames, JPCAP_BATCH_SIZE);
            /* Return only the initialized header and actual records. */
            bytes = FIELD_OFFSET(JPCAP_BATCH, Frames) + batch->Count * sizeof(JPCAP_FRAME);
            status = STATUS_SUCCESS;
            break;
        }
        break;
    }

    KeReleaseSpinLock(&gLock, oldIrql);
    return CompleteIrp(irp, status, bytes);
}

/* Deregisters the control device and NDIS filter, then frees the global capture ring. */
_Use_decl_annotations_
static VOID JpcapUnload(PDRIVER_OBJECT driverObject)
{
    UNREFERENCED_PARAMETER(driverObject);

    /* Remove the control device first, then let NDIS detach its modules. */
    if (gDevice != NULL)
    {
        NdisDeregisterDeviceEx(gDevice);
    }

    NdisFDeregisterFilterDriver(gFilterDriver);
    ExFreePoolWithTag(gRing, JPCAP_POOL_TAG);
    gRing = NULL;
}

/* Initialises driver state, registers the NDIS filter and creates the administrator-only control device. */
_Use_decl_annotations_
NTSTATUS DriverEntry(PDRIVER_OBJECT driverObject, PUNICODE_STRING registryPath)
{
    NDIS_FILTER_DRIVER_CHARACTERISTICS characteristics = { 0 };
    NDIS_DEVICE_OBJECT_ATTRIBUTES deviceAttributes = { 0 };
    NDIS_STRING friendlyName = RTL_CONSTANT_STRING(L"JollyPcap Transport");
    NDIS_STRING uniqueName = RTL_CONSTANT_STRING(L"{715C770A-0EF8-4273-B80E-6657C577C0ED}");
    NDIS_STRING serviceName = RTL_CONSTANT_STRING(L"JollyPcap");
    NDIS_STRING deviceName = RTL_CONSTANT_STRING(L"\\Device\\JollyPcap");
    NDIS_STRING linkName = RTL_CONSTANT_STRING(L"\\DosDevices\\JollyPcap");
    UNICODE_STRING security = RTL_CONSTANT_STRING(L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    PDRIVER_DISPATCH dispatch[IRP_MJ_MAXIMUM_FUNCTION + 1] = { 0 };
    PDEVICE_OBJECT deviceObject = NULL;
    NDIS_STATUS status = NDIS_STATUS_SUCCESS;

    UNREFERENCED_PARAMETER(registryPath);
    KeInitializeSpinLock(&gLock);
    KeInitializeMutex(&gSubmitMutex, 0);
    InitializeListHead(&gAdapters);
    driverObject->DriverUnload = JpcapUnload;

    gRing = (JPCAP_RING*)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*gRing), JPCAP_POOL_TAG);
    if (gRing == NULL)
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    JpcapRingReset(gRing);

    /* Register the first revision of the NDIS 6 filter callback interface. */
    RtlZeroMemory(&characteristics, sizeof(characteristics));
    characteristics.Header.Type = NDIS_OBJECT_TYPE_FILTER_DRIVER_CHARACTERISTICS;
    characteristics.Header.Revision = NDIS_FILTER_CHARACTERISTICS_REVISION_1;
    characteristics.Header.Size = (USHORT)NDIS_SIZEOF_FILTER_DRIVER_CHARACTERISTICS_REVISION_1;
    characteristics.MajorNdisVersion = 6;
    characteristics.MinorNdisVersion = 0;
    characteristics.MajorDriverVersion = 0;
    characteristics.MinorDriverVersion = 6;
    characteristics.FriendlyName = friendlyName;
    characteristics.UniqueName = uniqueName;
    characteristics.ServiceName = serviceName;
    characteristics.AttachHandler = JpcapAttach;
    characteristics.DetachHandler = JpcapDetach;
    characteristics.RestartHandler = JpcapRestart;
    characteristics.PauseHandler = JpcapPause;
    characteristics.SendNetBufferListsHandler = JpcapSend;
    characteristics.SendNetBufferListsCompleteHandler = JpcapSendComplete;
    characteristics.ReceiveNetBufferListsHandler = JpcapReceive;
    characteristics.ReturnNetBufferListsHandler = JpcapReturn;

    status = NdisFRegisterFilterDriver(driverObject, driverObject, &characteristics, &gFilterDriver);
    if (status != NDIS_STATUS_SUCCESS)
    {
        ExFreePoolWithTag(gRing, JPCAP_POOL_TAG);
        gRing = NULL;
        return (NTSTATUS)status;
    }

    /* Expose a small control device that only administrators/SYSTEM can open. */
    dispatch[IRP_MJ_CREATE] = JpcapDispatch;
    dispatch[IRP_MJ_CLOSE] = JpcapDispatch;
    dispatch[IRP_MJ_CLEANUP] = JpcapDispatch;
    dispatch[IRP_MJ_DEVICE_CONTROL] = JpcapDispatch;
    RtlZeroMemory(&deviceAttributes, sizeof(deviceAttributes));
    deviceAttributes.Header.Type = NDIS_OBJECT_TYPE_DEVICE_OBJECT_ATTRIBUTES;
    deviceAttributes.Header.Revision = NDIS_DEVICE_OBJECT_ATTRIBUTES_REVISION_1;
    deviceAttributes.Header.Size = (USHORT)NDIS_SIZEOF_DEVICE_OBJECT_ATTRIBUTES_REVISION_1;
    deviceAttributes.DeviceName = &deviceName;
    deviceAttributes.SymbolicName = &linkName;
    deviceAttributes.MajorFunctions = dispatch;
    deviceAttributes.DefaultSDDLString = &security;
    status = NdisRegisterDeviceEx(gFilterDriver, &deviceAttributes, &deviceObject, &gDevice);
    if (status != NDIS_STATUS_SUCCESS)
    {
        NdisFDeregisterFilterDriver(gFilterDriver);
        ExFreePoolWithTag(gRing, JPCAP_POOL_TAG);
        gRing = NULL;
    }

    return (NTSTATUS)status;
}
