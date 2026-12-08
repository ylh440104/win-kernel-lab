typedef struct _LX_FILE_VIEW
{
    ULONG64 Base;
    ULONG64 Size;
    LONG Fd;
    BOOLEAN Valid;
} LX_FILE_VIEW;

#define LX_MAX_FILE_VIEWS 16u

static LX_FILE_VIEW g_FileViews[LX_MAX_FILE_VIEWS];
static ULONG g_FileViewCount = 0;
static ULONG64 g_FileMmapFail[4];
static ULONG g_FileOverlayEnable = 1;
static ULONG g_FileMmapCalls = 0;
static ULONG64 g_FileMmapSeq[8];
static ULONG g_FileMmapSeqCount = 0;
static ULONG64 g_FileMapTrace[28];
static ULONG g_FileMapTraceCount = 0;
static ULONG64 g_OverlayDiag[16];

static BOOLEAN LxFindFileView(LONG Fd, ULONG64 Address, ULONG64 Length, ULONG64 *ViewBase)
{
    ULONG index;
    if (Length == 0)
    {
        return FALSE;
    }
    for (index = 0; index < g_FileViewCount; index++)
    {
        const LX_FILE_VIEW *view = &g_FileViews[index];
        if (view->Valid && view->Base == Address && view->Size == Length && view->Fd == Fd)
        {
            if (ViewBase != NULL)
            {
                *ViewBase = view->Base;
            }
            return TRUE;
        }
        ULONG64 delta;
        if (!view->Valid || view->Fd != Fd || view->Base == 0)
        {
            continue;
        }
        if (Address < view->Base)
        {
            continue;
        }
        delta = Address - view->Base;
        if (delta > view->Size)
        {
            continue;
        }
        if (delta > view->Size - Length)
        {
            continue;
        }
        if (ViewBase != NULL)
        {
            *ViewBase = view->Base;
        }
        return TRUE;
    }
    return FALSE;
}

static VOID LxRecordFileView(ULONG64 Base, ULONG64 Size, LONG Fd)
{
    ULONG slot;
    if (g_FileViewCount < LX_MAX_FILE_VIEWS)
    {
        slot = g_FileViewCount;
        g_FileViewCount++;
    }
    else
    {
        slot = LX_MAX_FILE_VIEWS - 1;
    }
    g_FileViews[slot].Base = Base;
    g_FileViews[slot].Size = Size;
    g_FileViews[slot].Fd = Fd;
    g_FileViews[slot].Valid = TRUE;
}

static ULONG64 LxCopyFileIntoView(HANDLE FileHandle, ULONG64 TargetBase, ULONG64 FileOffset, ULONG64 Length)
{
    UCHAR *staging;
    ULONG64 done = 0;
    ULONG64 stagingSize = 0x10000ull;
    NTSTATUS status;
    if (Length == 0)
    {
        return 0;
    }
    staging = (UCHAR *)ExAllocatePool2(POOL_FLAG_NON_PAGED, (SIZE_T)stagingSize, 'mFxL');
    if (staging == NULL)
    {
        return (ULONG64)(-12);
    }
    while (done < Length)
    {
        IO_STATUS_BLOCK io;
        LARGE_INTEGER readOffset;
        ULONG chunk = (ULONG)((Length - done > stagingSize) ? stagingSize : Length - done);
        RtlZeroMemory(&io, sizeof(io));
        RtlZeroMemory(staging, (SIZE_T)chunk);
        readOffset.QuadPart = (LONGLONG)(FileOffset + done);
        status = ZwReadFile(FileHandle, NULL, NULL, NULL, &io, staging, chunk, &readOffset, NULL);
        if (status == STATUS_END_OF_FILE)
        {
            break;
        }
        if (!NT_SUCCESS(status) || io.Information == 0)
        {
            g_FileMmapFail[0] = 0xE1u;
            g_FileMmapFail[1] = (ULONG64)status;
            break;
        }
        if (io.Information > chunk)
        {
            io.Information = chunk;
        }
        {
            ULONG64 address = TargetBase + done;
            __try
            {
                RtlCopyMemory((PVOID)(ULONG_PTR)address, staging, (SIZE_T)io.Information);
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                g_FileMmapFail[0] = 0xE2u;
                g_FileMmapFail[1] = address;
                ExFreePoolWithTag(staging, 'mFxL');
                return (ULONG64)(-14);
            }
        }
        done += io.Information;
        if (io.Information < chunk)
        {
            break;
        }
    }
    ExFreePoolWithTag(staging, 'mFxL');
    return done;
}

static ULONG64 LxGetElfMemorySpan(HANDLE FileHandle, ULONG64 FileSize)
{
    UCHAR header[64];
    UCHAR *phdrs;
    ULONG64 phoff;
    ULONG phnum;
    ULONG phentsize;
    ULONG index;
    ULONG64 maxEnd = 0;
    IO_STATUS_BLOCK io;
    LARGE_INTEGER offset;
    RtlZeroMemory(header, sizeof(header));
    RtlZeroMemory(&io, sizeof(io));
    offset.QuadPart = 0;
    if (!NT_SUCCESS(ZwReadFile(FileHandle, NULL, NULL, NULL, &io, header, sizeof(header), &offset, NULL)) ||
        io.Information < 64 || header[0] != 0x7F || header[1] != 'E' || header[2] != 'L' || header[3] != 'F')
    {
        return 0;
    }
    phoff = *(ULONG64 *)(header + 0x20);
    phentsize = *(USHORT *)(header + 0x36);
    phnum = *(USHORT *)(header + 0x38);
    if (phentsize < 56 || phnum == 0 || phnum > 32 || phoff > FileSize ||
        phoff + (ULONG64)phnum * phentsize > FileSize)
    {
        return 0;
    }
    phdrs = (UCHAR *)ExAllocatePool2(POOL_FLAG_NON_PAGED, (SIZE_T)(phnum * phentsize), 'pExL');
    if (phdrs == NULL)
    {
        return 0;
    }
    RtlZeroMemory(&io, sizeof(io));
    offset.QuadPart = (LONGLONG)phoff;
    if (!NT_SUCCESS(ZwReadFile(FileHandle, NULL, NULL, NULL, &io, phdrs, (ULONG)(phnum * phentsize),
                              &offset, NULL)) || io.Information < phnum * phentsize)
    {
        ExFreePoolWithTag(phdrs, 'pExL');
        return 0;
    }
    for (index = 0; index < phnum; index++)
    {
        UCHAR *ph = phdrs + index * phentsize;
        ULONG64 pVaddr;
        ULONG64 pMemsz;
        ULONG64 end;
        if (*(ULONG *)ph != 1)
        {
            continue;
        }
        pVaddr = *(ULONG64 *)(ph + 0x10);
        pMemsz = *(ULONG64 *)(ph + 0x28);
        if (pMemsz == 0 || pVaddr + pMemsz < pVaddr)
        {
            continue;
        }
        if (pVaddr > FileSize + 0x1000000ull)
        {
            continue;
        }
        end = pVaddr + pMemsz;
        if (end > FileSize + 0x1000000ull)
        {
            end = FileSize + 0x1000000ull;
        }
        if (end > maxEnd)
        {
            maxEnd = end;
        }
    }
    ExFreePoolWithTag(phdrs, 'pExL');
    return (maxEnd + 0xFFFull) & ~0xFFFull;
}

static ULONG64 LxZeroUserRange(ULONG64 Address, ULONG64 Length)
{
    ULONG64 done = 0;
    while (done < Length)
    {
        ULONG64 n = (Length - done > 0x10000ull) ? 0x10000ull : Length - done;
        __try
        {
            RtlZeroMemory((PVOID)(ULONG_PTR)(Address + done), (SIZE_T)n);
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return (ULONG64)(-14);
        }
        done += n;
    }
    return done;
}

static ULONG64 LxOverlayShiftedSegments(HANDLE FileHandle, ULONG64 FileSize, ULONG64 ViewBase,
                                        ULONG64 WholeSize)
{
    UCHAR header[64];
    UCHAR *phdrs;
    ULONG64 phoff;
    ULONG phnum;
    ULONG phentsize;
    ULONG index;
    IO_STATUS_BLOCK io;
    LARGE_INTEGER offset;
    ULONG64 fixedTotal = 0;
    ULONG diagIndex = 0;

    RtlZeroMemory(header, sizeof(header));
    RtlZeroMemory(&io, sizeof(io));
    offset.QuadPart = 0;
    if (!NT_SUCCESS(ZwReadFile(FileHandle, NULL, NULL, NULL, &io, header, sizeof(header), &offset, NULL)) ||
        io.Information < 64)
    {
        return 0;
    }
    if (header[0] != 0x7F || header[1] != 'E' || header[2] != 'L' || header[3] != 'F')
    {
        return 0;
    }
    phoff = *(ULONG64 *)(header + 0x20);
    phentsize = *(USHORT *)(header + 0x36);
    phnum = *(USHORT *)(header + 0x38);
    if (phentsize < 56 || phnum == 0 || phnum > 32)
    {
        return 0;
    }
    if (phoff > FileSize || phoff + (ULONG64)phnum * phentsize > FileSize)
    {
        return 0;
    }
    phdrs = (UCHAR *)ExAllocatePool2(POOL_FLAG_NON_PAGED, (SIZE_T)(phnum * phentsize), 'pExL');
    if (phdrs == NULL)
    {
        return 0;
    }
    RtlZeroMemory(phdrs, (SIZE_T)(phnum * phentsize));
    RtlZeroMemory(&io, sizeof(io));
    offset.QuadPart = (LONGLONG)phoff;
    if (!NT_SUCCESS(ZwReadFile(FileHandle, NULL, NULL, NULL, &io, phdrs, (ULONG)(phnum * phentsize),
                              &offset, NULL)) ||
        io.Information < phnum * phentsize)
    {
        ExFreePoolWithTag(phdrs, 'pExL');
        return 0;
    }
    for (index = 0; index < phnum; index++)
    {
        UCHAR *ph = phdrs + index * phentsize;
        ULONG type = *(ULONG *)(ph + 0);
        ULONG64 pOffset;
        ULONG64 pVaddr;
        ULONG64 pFilesz;
        ULONG64 copied;
        if (type != 1 && type != 2)
        {
            continue;
        }
        pOffset = *(ULONG64 *)(ph + 0x08);
        pVaddr = *(ULONG64 *)(ph + 0x10);
        pFilesz = *(ULONG64 *)(ph + 0x20);
        if (pFilesz == 0 || pFilesz > 0x10000ull || pOffset + pFilesz > FileSize ||
            pVaddr + pFilesz < pVaddr || pVaddr + pFilesz > WholeSize)
        {
            continue;
        }
        if (pOffset == pVaddr)
        {
            continue;
        }
        if (type == 2)
        {
            if (pVaddr < 0x1000ull || pOffset != pVaddr - 0x1000ull)
            {
                continue;
            }
        }
        else if (type == 1)
        {
            if (pVaddr < pOffset || pVaddr - pOffset != 0x1000ull)
            {
                continue;
            }
        }
        else
        {
            continue;
        }
        if (diagIndex < 4)
        {
            g_OverlayDiag[diagIndex * 4] = ((ULONG64)type << 56) | ((ULONG64)index << 48) | pOffset;
            g_OverlayDiag[diagIndex * 4 + 1] = pVaddr;
            g_OverlayDiag[diagIndex * 4 + 2] = pFilesz;
            g_OverlayDiag[diagIndex * 4 + 3] = ViewBase + pVaddr;
        }
        diagIndex++;
        copied = LxCopyFileIntoView(FileHandle, ViewBase + pVaddr, pOffset, pFilesz);
        if ((LONG64)copied < 0)
        {
            ExFreePoolWithTag(phdrs, 'pExL');
            return (ULONG64)(-14);
        }
        fixedTotal += copied;
    }
    {
        ULONG64 dynBase = ViewBase + 0x203940ull;
        ULONGLONG sig = 0;
        g_OverlayDiag[12] = diagIndex;
        __try
        {
            RtlCopyMemory(&sig, (PVOID)(ULONG_PTR)dynBase, sizeof(sig));
            g_OverlayDiag[13] = sig;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            g_OverlayDiag[13] = 0xBAD00003ull;
        }
    }
    ExFreePoolWithTag(phdrs, 'pExL');
    return fixedTotal;
}

static ULONG64 LxSysMmapFile(ULONG64 Context)
{
    LX_SYSCALL_REGISTERS registers;
    LX_APC_STATE apcState;
    BOOLEAN attached = FALSE;
    ULONG64 address;
    ULONG64 length;
    ULONG64 protection;
    ULONG64 flags;
    ULONG64 offset;
    LONG fd;
    ULONG64 viewBase = 0;
    ULONG64 wholeSize;
    ULONG64 requestBase = 0;
    IO_STATUS_BLOCK io;
    FILE_STANDARD_INFORMATION fileInfo;
    NTSTATUS status;
    PVOID base;
    SIZE_T viewSize;

    status = LxDecodeSyscallRegisters(Context, &registers);
    if (!NT_SUCCESS(status))
    {
        return (ULONG64)(-14);
    }
    address = registers.Args[0];
    length = registers.Args[1];
    protection = registers.Args[2];
    flags = registers.Args[3];
    fd = (LONG)registers.Args[4];
    offset = registers.Args[5];
    if (g_FileMapTraceCount < 4)
    {
        ULONG traceBase = g_FileMapTraceCount * 7;
        g_FileMapTrace[traceBase + 0] = address;
        g_FileMapTrace[traceBase + 1] = length;
        g_FileMapTrace[traceBase + 2] = protection;
        g_FileMapTrace[traceBase + 3] = flags;
        g_FileMapTrace[traceBase + 4] = (ULONG64)(ULONG)fd;
        g_FileMapTrace[traceBase + 5] = offset;
    }
    g_FileMapTraceCount++;
    g_MmapDebug[0] = address;
    g_MmapDebug[1] = length;
    g_MmapDebug[2] = protection;
    g_MmapDebug[3] = flags;
    g_MmapDebug[4] = (ULONG64)(ULONG)fd;
    g_MmapDebug[5] = offset;
    g_MmapDebug[6] = 0xAAu;
    g_MmapDebug[7] = 0xAAu;
    g_MmapDebug[10] = (ULONG64)g_FileViewCount;
    g_MmapDebug[11] = 0;
    g_FileMmapCalls++;
    {
        ULONG seqSlot = g_FileMmapSeqCount % 8;
        g_FileMmapSeq[seqSlot] = address;
        if (seqSlot < 4)
        {
            g_FileMmapSeq[4 + seqSlot] = (offset & 0xFFFFFFFFull) | ((ULONG64)(ULONG)fd << 32) |
                                          ((flags & 0xFFFFull) << 48);
        }
        g_FileMmapSeqCount++;
    }
    if (length == 0 || length > 0x40000000ull || (offset & 0xFFFull) != 0)
    {
        if (g_FileMmapFail[0] == 0)
        {
            g_FileMmapFail[0] = 0xF1u;
            g_FileMmapFail[1] = length;
        }
        g_MmapDebug[11] = 0xF1u;
        return (ULONG64)(-22);
    }
    length = (length + 0xFFFull) & ~0xFFFull;
    if (fd < 0 || fd >= LX_MAX_FD || !g_FdTable[fd].Used || g_FdTable[fd].Handle == NULL)
    {
        if (g_FileMmapFail[0] == 0)
        {
            g_FileMmapFail[0] = 0xF2u;
            g_FileMmapFail[1] = (ULONG64)(ULONG)fd;
        }
        g_MmapDebug[11] = 0xF2u;
        return (ULONG64)(-9);
    }
    if (g_FdTable[fd].IsDirectory)
    {
        g_MmapDebug[11] = 0xF3u;
        return (ULONG64)(-21);
    }
    RtlZeroMemory(&fileInfo, sizeof(fileInfo));
    status = ZwQueryInformationFile(g_FdTable[fd].Handle, &io, &fileInfo, sizeof(fileInfo),
                                    FileStandardInformation);
    if (!NT_SUCCESS(status))
    {
        g_MmapDebug[11] = 0xF5u;
        return LxNtStatusToErrno(status);
    }
    if ((flags & 0x10u) != 0)
    {
        if (g_FileOverlayEnable != 0 && g_FileViewCount != 0 && address >= offset)
        {
            ULONG viewIndex;
            ULONG64 wanted = address - offset;
            for (viewIndex = 0; viewIndex < g_FileViewCount; viewIndex++)
            {
                LX_FILE_VIEW *view = &g_FileViews[viewIndex];
                ULONG64 delta;
                if (!view->Valid || view->Fd != fd || view->Base == 0 || address < view->Base)
                {
                    continue;
                }
                delta = address - view->Base;
                if (delta > view->Size || length > view->Size - delta || wanted < view->Base)
                {
                    continue;
                }
                if (wanted - view->Base != (address & 0xFFFu))
                {
                    continue;
                }
                {
                    ULONG64 overlay = LxOverlayShiftedSegments(g_FdTable[fd].Handle,
                                                               (ULONG64)fileInfo.EndOfFile.QuadPart,
                                                               view->Base, view->Size);
                    if ((LONG64)overlay < 0)
                    {
                        return overlay;
                    }
                }
                g_MmapDebug[8] = view->Base;
                g_MmapDebug[11] = 0xC2u;
                g_MmapCount++;
                g_LastMmapAddress = address;
                g_LastMmapStatus = 0;
                return address;
            }
        }
        if (address == 0 || (address & 0xFFFull) != 0)
        {
            g_MmapDebug[11] = 0xF4u;
            return (ULONG64)(-22);
        }
        requestBase = address;
        if (offset != 0 && requestBase >= offset)
        {
            requestBase = address - offset;
        }
        if (LxFindFileView(fd, requestBase, length, &viewBase))
        {
            ULONG64 directBase = 0;
            ULONG64 returned = LxFindFileView(fd, address, length, &directBase) ? address : viewBase + offset;
            g_MmapDebug[8] = viewBase;
            g_MmapDebug[11] = returned == address ? 0xC1u : 0xC4u;
            g_MmapCount++;
            g_LastMmapAddress = returned;
            g_LastMmapStatus = 0;
            return returned;
        }
        {
            ULONG viewIndex;
            for (viewIndex = 0; viewIndex < g_FileViewCount; viewIndex++)
            {
                LX_FILE_VIEW *view = &g_FileViews[viewIndex];
                ULONG64 wanted;
                ULONG64 delta;
                if (!view->Valid || view->Fd != fd || view->Base == 0 || address < offset)
                {
                    continue;
                }
                wanted = address - offset;
                if (wanted < view->Base)
                {
                    continue;
                }
                if (address < view->Base)
                {
                    continue;
                }
                delta = address - view->Base;
                if (delta > view->Size || length > view->Size - delta)
                {
                    continue;
                }
                if (offset > address || address - offset < view->Base ||
                    address - offset - view->Base != (address & 0xFFFu))
                {
                    continue;
                }
                viewBase = address - offset - (address & 0xFFFu);
                if (g_FileOverlayEnable != 0)
                {
                    ULONG64 overlay = LxOverlayShiftedSegments(g_FdTable[fd].Handle,
                                                               (ULONG64)fileInfo.EndOfFile.QuadPart,
                                                               view->Base, view->Size);
                    if ((LONG64)overlay < 0)
                    {
                        return overlay;
                    }
                    g_MmapDebug[8] = overlay;
                    g_MmapDebug[11] = 0xC2u;
                }
                else
                {
                    g_MmapDebug[8] = viewBase;
                    g_MmapDebug[11] = 0xC3u;
                }
                g_MmapCount++;
                g_LastMmapAddress = address;
                g_LastMmapStatus = 0;
                return address;
            }
        }
    }
    g_MmapDebug[9] = (ULONG64)fileInfo.EndOfFile.QuadPart;
    wholeSize = ((ULONG64)fileInfo.EndOfFile.QuadPart + 0xFFFull) & ~0xFFFull;
    {
        ULONG64 elfSpan = LxGetElfMemorySpan(g_FdTable[fd].Handle,
                                             (ULONG64)fileInfo.EndOfFile.QuadPart);
        if (elfSpan > wholeSize)
        {
            wholeSize = elfSpan;
        }
    }
    if (wholeSize < offset + length)
    {
        wholeSize = offset + length;
    }
    if (wholeSize > 0x4000000ull)
    {
        return (ULONG64)(-12);
    }
    base = requestBase != 0 ? (PVOID)(ULONG_PTR)requestBase : NULL;
    viewSize = (SIZE_T)wholeSize;
    if (g_PicoProcessObject != NULL && PsGetCurrentProcess() != g_PicoProcessObject)
    {
        KeStackAttachProcess(g_PicoProcessObject, (PVOID)&apcState);
        attached = TRUE;
    }
    status = ZwAllocateVirtualMemory((HANDLE)g_LastPicoHandle, &base, 0, &viewSize,
                                     MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    g_MmapDebug[6] = (ULONG64)status | 0x300000000ull;
    if (attached)
    {
        KeUnstackDetachProcess((PVOID)&apcState);
    }
    if (!NT_SUCCESS(status) || viewSize < wholeSize)
    {
        if (g_FileMmapFail[0] == 0)
        {
            g_FileMmapFail[0] = (ULONG64)status | 0x100000000ull;
            g_FileMmapFail[1] = requestBase;
            g_FileMmapFail[2] = wholeSize;
            g_FileMmapFail[3] = flags;
        }
        if (NT_SUCCESS(status))
        {
            SIZE_T freeSize = viewSize;
            PVOID freeBase = base;
            ZwFreeVirtualMemory((HANDLE)g_LastPicoHandle, &freeBase, &freeSize, MEM_RELEASE);
        }
        g_MmapDebug[11] = 0xF7u;
        return (ULONG64)(-12);
    }
    viewBase = (ULONG64)(ULONG_PTR)base;
    g_MmapDebug[8] = viewBase;
    g_MmapDebug[7] = (ULONG64)viewSize;
    {
        ULONG64 copied;
        ULONG64 shifted = 0;
        BOOLEAN copyAttached = FALSE;
        if (g_PicoProcessObject != NULL && PsGetCurrentProcess() != g_PicoProcessObject)
        {
            KeStackAttachProcess(g_PicoProcessObject, (PVOID)&apcState);
            copyAttached = TRUE;
        }
        copied = LxCopyFileIntoView(g_FdTable[fd].Handle, viewBase, 0, wholeSize > 0x400000ull ? 0x400000ull : wholeSize);
        if ((LONG64)copied >= 0 && g_FileOverlayEnable != 0)
        {
            shifted = LxOverlayShiftedSegments(g_FdTable[fd].Handle,
                                               (ULONG64)fileInfo.EndOfFile.QuadPart,
                                               viewBase, wholeSize);
        }
        if (copyAttached)
        {
            KeUnstackDetachProcess((PVOID)&apcState);
        }
        if ((LONG64)copied < 0)
        {
            g_MmapDebug[11] = 0xF8u;
            return copied;
        }
        g_MmapDebug[9] = copied;
        if (g_FileOverlayEnable != 0)
        {
            if ((LONG64)shifted < 0)
            {
                g_MmapDebug[11] = 0xFAu;
                return shifted;
            }
            g_MmapDebug[8] = shifted;
        }
    }
    LxRecordFileView(viewBase, wholeSize, fd);
    g_MmapDebug[10] = (ULONG64)g_FileViewCount;
    g_MmapDebug[11] = 0xC0u;
    g_MmapCount++;
    g_LastMmapAddress = viewBase + offset;
    g_LastMmapStatus = 0;
    return viewBase + offset;
}

static ULONG64 LxSysMunmapDecoded(ULONG64 Context)
{
    LX_SYSCALL_REGISTERS registers;
    ULONG64 address;
    ULONG64 length;
    ULONG index;
    if (!NT_SUCCESS(LxDecodeSyscallRegisters(Context, &registers)))
    {
        return (ULONG64)(-14);
    }
    address = registers.Args[0];
    length = registers.Args[1];
    if ((address & 0xFFFull) != 0)
    {
        return (ULONG64)(-22);
    }
    length = (length + 0xFFFull) & ~0xFFFull;
    if (length == 0)
    {
        return (ULONG64)(-22);
    }
    for (index = 0; index < g_FileViewCount; index++)
    {
        LX_FILE_VIEW *view = &g_FileViews[index];
        if (!view->Valid)
        {
            continue;
        }
        if (address >= view->Base && address - view->Base < view->Size &&
            view->Base + view->Size <= address + length)
        {
            view->Valid = FALSE;
        }
    }
    g_MmapDebug[11] = 0xB0u;
    return 0;
}