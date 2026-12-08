#include <ntddk.h>
#include <intrin.h>

typedef struct _LX_APC_STATE
{
    UCHAR Reserved[0x40];
} LX_APC_STATE;

typedef struct _LX_FILE_INTERNAL_INFORMATION
{
    LARGE_INTEGER IndexNumber;
} LX_FILE_INTERNAL_INFORMATION;

typedef struct _LX_FILE_BOTH_DIR_INFORMATION
{
    ULONG NextEntryOffset;
    ULONG FileIndex;
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    LARGE_INTEGER EndOfFile;
    LARGE_INTEGER AllocationSize;
    ULONG FileAttributes;
    ULONG FileNameLength;
    ULONG EaSize;
    CCHAR ShortNameLength;
    WCHAR ShortName[12];
    WCHAR FileName[1];
} LX_FILE_BOTH_DIR_INFORMATION;

#define LX_DEVICE_NAME L"\\Device\\Lxrun"
#define LX_SYMLINK_NAME L"\\DosDevices\\Lxrun"

#define LX_IOCTL_QUERY CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define LX_IOCTL_REGISTER CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define LX_IOCTL_CREATE_PICO CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define LX_IOCTL_LOAD_ELF CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define LX_IOCTL_CREATE_THREAD CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define LX_ELF_MAX_SEGMENTS 16

typedef struct _LX_ELF_SEG
{
    ULONG64 Vaddr;
    ULONG64 FileOffset;
    ULONG64 FileSize;
    ULONG64 MemSize;
    ULONG Flags;
} LX_ELF_SEG;

typedef struct _LX_ELF_LOAD
{
    ULONG64 ImageSize;
    ULONG64 MinVaddr;
    ULONG64 EntryPoint;
    ULONG SegmentCount;
    ULONG DataSize;
    ULONG Reserved;
    ULONG64 PhdrAddress;
    ULONG PhdrCount;
    ULONG PhdrEntrySize;
} LX_ELF_LOAD;

#define LX_MAX_NEEDED 8u
#define LX_MAX_INTERP 128u

typedef struct _LX_ELF_DYNAMIC_INFO
{
    ULONG64 InterpVaddr;
    ULONG64 InterpOffset;
    ULONG InterpSize;
    ULONG HasInterp;
    ULONG64 DynamicVaddr;
    ULONG64 DynamicOffset;
    ULONG64 DynamicSize;
    ULONG HasDynamic;
    ULONG DynamicCount;
    ULONG64 StrTabVaddr;
    ULONG64 SymTabVaddr;
    ULONG64 RelaVaddr;
    ULONG64 RelaSize;
    ULONG64 RelaCount;
    ULONG64 JmpRelVaddr;
    ULONG64 JmpRelSize;
    ULONG64 JmpRelCount;
    ULONG64 PltGotVaddr;
    ULONG64 InitVaddr;
    ULONG64 FiniVaddr;
    ULONG64 SonameOffset;
    ULONG64 HashVaddr;
    ULONG64 GnuHashVaddr;
    ULONG64 RelrVaddr;
    ULONG64 RelrSize;
    ULONG64 RelrCount;
    ULONG64 TlsVaddr;
    ULONG64 TlsFileSize;
    ULONG64 TlsMemSize;
    ULONG64 TlsAlign;
    ULONG64 InitArrayVaddr;
    ULONG64 InitArraySize;
    ULONG64 FiniArrayVaddr;
    ULONG64 FiniArraySize;
    ULONG64 Flags;
    ULONG64 Flags1;
    ULONG64 SymCountFromHash;
    ULONG NeededCount;
    ULONG NeededOffsets[LX_MAX_NEEDED];
} LX_ELF_DYNAMIC_INFO;

typedef struct _LX_ELF_RELA
{
    ULONG64 Offset;
    ULONG64 Info;
    LONG64 Addend;
} LX_ELF_RELA;

#define LX_R_X86_64_NONE 0u
#define LX_R_X86_64_64 1u
#define LX_R_X86_64_GLOB_DAT 6u
#define LX_R_X86_64_JUMP_SLOT 7u
#define LX_R_X86_64_RELATIVE 8u
#define LX_R_X86_64_DTPMOD64 16u
#define LX_R_X86_64_DTPOFF64 17u
#define LX_R_X86_64_TPOFF64 18u
#define LX_R_X86_64_IRELATIVE 37u
#define LX_MAX_RELOCATIONS 4096u

typedef struct _LX_RELOC_STATS
{
    ULONG RelativeCount;
    ULONG JumpSlotCount;
    ULONG GlobDatCount;
    ULONG UnsupportedCount;
    ULONG WriteFailCount;
    ULONG TotalCount;
    ULONG64 FirstOffset;
    ULONG64 FirstAddend;
    ULONG64 FirstWritten;
    ULONG64 FirstReadBack;
    NTSTATUS FirstWriteStatus;
} LX_RELOC_STATS;

typedef struct _LX_ELF_SYM
{
    ULONG NameOffset;
    UCHAR Info;
    UCHAR Other;
    USHORT Shndx;
    ULONG64 Value;
    ULONG64 Size;
} LX_ELF_SYM;

#define LX_MAX_SYMBOLS 512u
#define LX_MAX_SYMBOL_NAME 48u

typedef struct _LX_SYMBOL_ENTRY
{
    ULONG NameOffset;
    ULONG RelocOffset;
    ULONG64 RelocAddend;
    ULONG Resolved;
    ULONG64 ResolvedAddress;
    CHAR Name[LX_MAX_SYMBOL_NAME];
} LX_SYMBOL_ENTRY;

typedef struct _LX_SYMBOL_INFO
{
    ULONG TotalSyms;
    ULONG DumpedCount;
    ULONG Truncated;
    ULONG StrTabReadable;
    ULONG StrTabStatus;
    ULONG64 NameFileOffset;
    ULONG NameByte0;
    ULONG NameByte1;
    ULONG64 StrTabVaddr;
    ULONG64 SymTabVaddr;
    ULONG64 SymCount;
    LX_SYMBOL_ENTRY Entries[LX_MAX_SYMBOLS];
} LX_SYMBOL_INFO;

#define LX_STUB_SIZE 16u
#define LX_STUB_AREA_SIZE 0x10000u
#define LX_TLS_AREA_OFFSET 0xC000u
#define LX_TLS_TCB_SIZE 0x700u
#define LX_TLS_BLOCK_MAX 0x2000u
#define LX_BUILTIN_AREA_OFFSET 0x8000u
#define LX_BUILTIN_MAX_SIZE 0x4000u
#define LX_BUILTIN_BRK_OFFSET 0x0200u
#define LX_BUILTIN_MALLOC_MAX 96u

typedef struct _LX_BUILTIN_STATS
{
    ULONG Written;
    ULONG TotalBytes;
    ULONG64 AreaBase;
    ULONG FailCount;
    NTSTATUS LastStatus;
    ULONG Registered;
    CHAR LastName[LX_MAX_SYMBOL_NAME];
    ULONG64 LastAddress;
    ULONG64 BrkAddress;
    ULONG BrkOkCount;
    ULONG64 BrkDbg0;
    ULONG64 BrkDbg1;
    ULONG64 BrkDbg2;
    ULONG64 BrkDbg3;
    ULONG64 BrkDbg4;
    ULONG64 BrkDbg5;
    ULONG BrkDumpCount;
    ULONG BrkRejectCount;
    ULONG64 BrkLastBad;
    ULONG BrkInitStatus;
} LX_BUILTIN_STATS;

typedef struct _LX_SYMBOL_BINDING
{
    const char *Name;
    ULONG SyscallNumber;
} LX_SYMBOL_BINDING;

typedef struct _LX_STUB_STATS
{
    ULONG StubCount;
    ULONG StubFound;
    ULONG StubSlot;
    ULONG StubUnknown;
    ULONG StubWriteFail;
    ULONG64 StubAreaBase;
    ULONG64 StubViewSize;
    ULONG64 LastStubAddress;
    ULONG64 LastStubSyscall;
    NTSTATUS LastStubStatus;
    CHAR LastStubName[LX_MAX_SYMBOL_NAME];
} LX_STUB_STATS;

#define LX_MAX_LIBS 4u
#define LX_LIB_BASE_STEP 0x4000000ull
#define LX_LIB_IMAGE_MAX 0x400000u
#define LX_INTERP_BASE 0x15000000ull
#define LX_MAX_LIB_SYMBOLS 512u

typedef struct _LX_LIB_ENTRY
{
    ULONG Used;
    ULONG Index;
    ULONG64 BaseAddress;
    ULONG64 ImageSize;
    ULONG64 EntryPoint;
    ULONG64 PhdrAddress;
    ULONG PhdrCount;
    ULONG PhdrEntrySize;
    ULONG HasDynamic;
    ULONG64 DynamicOffset;
    ULONG64 DynamicSize;
    ULONG64 StrTabVaddr;
    ULONG64 SymTabVaddr;
    ULONG NeededCount;
    ULONG NeededOffsets[LX_MAX_NEEDED];
    ULONG RelaCount;
    ULONG RelaApplied;
    ULONG SymCount;
    ULONG64 FirstSymValue;
    ULONG64 GotProbe;
    ULONG RelrCount;
    ULONG RelrApplied;
    ULONG64 InitArrayVaddr;
    ULONG InitArrayCount;
    ULONG InitArrayCalled;
    ULONG64 TlsVaddr;
    ULONG64 TlsFileSize;
    ULONG64 TlsMemSize;
    ULONG64 TlsOffset;
    ULONG64 TlsBlockBase;
    ULONG TlsAllocated;
    ULONG TpoffCount;
    ULONG64 TpoffOffsets[64];
    ULONG TpoffApplied;
    ULONG64 EntryOffset;
    ULONG SymDumped;
    ULONG LoadStatus;
    CHAR Name[LX_MAX_SYMBOL_NAME];
    CHAR FirstSymbol[LX_MAX_SYMBOL_NAME];
} LX_LIB_ENTRY;

typedef struct _LX_LIB_STATS
{
    ULONG Attempted;
    ULONG Loaded;
    ULONG Failed;
    ULONG LastStatus;
    ULONG TotalSymbols;
    ULONG TotalRelocs;
    ULONG NameResolveFail;
    ULONG PathResolveFail;
    LX_LIB_ENTRY Libs[LX_MAX_LIBS];
} LX_LIB_STATS;

#define LX_MAX_GLOBAL_SYMBOLS 768u

typedef struct _LX_GLOBAL_SYMBOL
{
    CHAR Name[LX_MAX_SYMBOL_NAME];
    ULONG64 Address;
    ULONG LibIndex;
    ULONG IsFunction;
    ULONG Source;
} LX_GLOBAL_SYMBOL;

typedef struct _LX_GLOBAL_TABLE
{
    ULONG Count;
    ULONG Capacity;
    ULONG ProbeCount;
    ULONG ProbeHit;
    ULONG CrossResolved;
    ULONG CrossMiss;
    CHAR LastMissName[LX_MAX_SYMBOL_NAME];
    CHAR LastHitName[LX_MAX_SYMBOL_NAME];
    ULONG64 LastHitAddress;
    LX_GLOBAL_SYMBOL Entries[LX_MAX_GLOBAL_SYMBOLS];
} LX_GLOBAL_TABLE;

#define LX_PT_NULL 0u
#define LX_PT_LOAD 1u
#define LX_PT_DYNAMIC 2u
#define LX_PT_INTERP 3u
#define LX_PT_TLS 7u
#define LX_DT_NULL 0u
#define LX_DT_NEEDED 1u
#define LX_DT_PLTRELSZ 2u
#define LX_DT_PLTGOT 3u
#define LX_DT_HASH 4u
#define LX_DT_STRTAB 5u
#define LX_DT_SYMTAB 6u
#define LX_DT_RELA 7u
#define LX_DT_RELASZ 8u
#define LX_DT_RELAENT 9u
#define LX_DT_STRSZ 10u
#define LX_DT_SYMENT 11u
#define LX_DT_INIT 12u
#define LX_DT_FINI 13u
#define LX_DT_SONAME 14u
#define LX_DT_RPATH 15u
#define LX_DT_SYMBOLIC 16u
#define LX_DT_INIT_ARRAY 25u
#define LX_DT_FINI_ARRAY 26u
#define LX_DT_INIT_ARRAYSZ 27u
#define LX_DT_FINI_ARRAYSZ 28u
#define LX_DT_RELRSZ 35u
#define LX_DT_RELR 36u
#define LX_DT_RELRENT 37u
#define LX_DT_GNU_HASH 0x6ffffef5u
#define LX_DT_FLAGS 30u
#define LX_DT_FLAGS_1 0x6ffffffbu
#define LX_DT_REL 17u
#define LX_DT_RELSZ 18u
#define LX_DT_RELENT 19u
#define LX_DT_PLTREL 20u
#define LX_DT_DEBUG 21u
#define LX_DT_TEXTREL 22u
#define LX_DT_JMPREL 23u
#define LX_DT_BIND_NOW 24u
#define LX_DT_RUNPATH 29u
#define LX_DT_MAX_ENTRIES 32u

#define LX_PICO_INFO_SIZE 0x58
#define LX_PICO_ROUTINES_SIZE 0x60

#define LX_RVA_PSP_PICO_REG_DISABLED 0xF05880u
#define LX_RVA_PSP_PICO_ROUTINES 0xF05820u
#define LX_FLAG_RIP_DISP 0x29E5C0u
#define PICO_SCAN_BYTES 0x2000u
#define LX_PICO_SCAN_LIMIT 0x2000u
#define LX_ROUTINES_RIP_DISP 0x29E5D1u

#define LX_LDR_DLL_BASE 0x30
#define LX_LDR_BASE_NAME 0x58

typedef struct _LX_QUERY_RESULT
{
    ULONG Magic;
    ULONG HasExport;
    ULONG64 ExportAddr;
    ULONG RegisterStatus;
    ULONG DeviceOk;
    ULONG64 NtosBase;
    ULONG OldFlag;
    ULONG RegisterStatus2;
    ULONG Pad0;
    ULONG64 FlagAddr;
    UCHAR FlagNear[16];
    ULONG SizeOfImage;
    ULONG FoundNameLen;
    UCHAR FoundName[16];
    ULONG64 EntryRaw[12];
    ULONG AltFlag4;
    UCHAR AltFlagNear[8];
    UCHAR ThunkBytes[16];
    ULONG64 LockFnAddr;
    ULONG64 UnlockFnAddr;
    UCHAR LockedBytes[8];
    UCHAR CreateBytes[32];
    UCHAR FullBytes[256];
    ULONG64 RoutinesAddr;
    UCHAR RoutinesBytes[96];
    ULONG64 CreateFnAddr;
    UCHAR CreateFnBytes[32];
    ULONG64 PicoHandle;
    ULONG PicoStatus;
    ULONG ParentStatus;
    ULONG ElfStatus;
    ULONG ElfMapStatus;
    ULONG64 ElfBase;
    ULONG64 DynInterpVaddr;
    ULONG DynHasInterp;
    ULONG DynHasDynamic;
    ULONG64 DynDynamicVaddr;
    ULONG64 DynDynamicSize;
    ULONG DynDynamicCount;
    ULONG64 ParseDbgMinVaddr;
    ULONG64 ParseDbgImageSize;
    ULONG64 ParseDbgDynOff;
    ULONG64 ParseDbgStrTab;
    ULONG64 ParseTags[32];
    ULONG64 ParseTags2[8];
    ULONG64 DynParseMinVaddr;
    ULONG64 DynStrTabVaddr;
    ULONG64 DynSymTabVaddr;
    ULONG64 DynRelaVaddr;
    ULONG64 DynRelaSize;
    ULONG64 DynRelaCount;
    ULONG64 DynJmpRelVaddr;
    ULONG64 DynJmpRelSize;
    ULONG64 DynJmpRelCount;
    ULONG64 DynPltGotVaddr;
    ULONG64 DynInitVaddr;
    ULONG64 DynFiniVaddr;
    ULONG64 DynSonameOffset;
    ULONG DynNeededCount;
    ULONG DynNeededOffsets[8];
    ULONG RelocRelativeCount;
    ULONG RelocJumpSlotCount;
    ULONG RelocGlobDatCount;
    ULONG RelocUnsupportedCount;
    ULONG RelocWriteFailCount;
    ULONG RelocTotalCount;
    ULONG64 RelocFirstOffset;
    ULONG64 RelocFirstAddend;
    ULONG64 RelocFirstWritten;
    ULONG64 RelocFirstReadBack;
    ULONG RelocFirstStatus;
    ULONG SymTotal;
    ULONG SymDumped;
    ULONG SymTruncated;
    ULONG SymStrTabReadable;
    ULONG SymStrTabStatus;
    ULONG64 SymNameFileOffset;
    ULONG SymNameByte0;
    ULONG SymNameByte1;
    ULONG64 SymSymTabVaddr;
    ULONG64 SymStrTabVaddr;
    ULONG SymNameOffsets[LX_MAX_SYMBOLS];
    ULONG SymRelocOffsets[LX_MAX_SYMBOLS];
    CHAR SymNames[LX_MAX_SYMBOLS][32];
    ULONG StubCount;
    ULONG StubFound;
    ULONG StubUnknown;
    ULONG StubWriteFail;
    ULONG64 StubAreaBase;
    ULONG64 StubLastAddress;
    ULONG64 StubLastSyscall;
    ULONG StubLastStatus;
    CHAR StubLastName[48];
    ULONG StubSlotUsed;
    ULONG LibAttempted;
    ULONG LibLoaded;
    ULONG LibFailed;
    ULONG LibLastStatus;
    ULONG LibTotalSymbols;
    ULONG LibTotalRelocs;
    ULONG LibNameResolveFail;
    ULONG LibPathResolveFail;
    ULONG LibUsed[4];
    ULONG LibStatus[4];
    ULONG LibSymCount[4];
    ULONG64 LibFirstSymValue[4];
    ULONG64 LibSymTab[4];
    ULONG64 LibGot12C0[4];
    ULONG64 DiagGlobalSinm;
    ULONG64 DiagMainGot;
    ULONG LibRelaCount[4];
    ULONG LibRelaApplied[4];
    ULONG LibNeededCount[4];
    ULONG64 LibBase[4];
    ULONG64 LibImageSize[4];
    ULONG64 LdsoEntry;
    ULONG64 LdsoBase;
    CHAR LibNames[4][48];
    ULONG GlobalCount;
    ULONG GlobalCapacity;
    ULONG GlobalProbeCount;
    ULONG GlobalProbeHit;
    ULONG GlobalCrossResolved;
    ULONG GlobalCrossMiss;
    ULONG64 GlobalLastHitAddress;
    CHAR GlobalLastMissName[48];
    CHAR GlobalLastHitName[48];
    CHAR GlobalFirstNames[8][48];
    ULONG BuiltinWritten;
    ULONG BuiltinTotalBytes;
    ULONG BuiltinFailCount;
    ULONG BuiltinRegistered;
    ULONG BuiltinLastStatus;
    ULONG64 BuiltinAreaBase;
    ULONG64 BuiltinLastAddress;
    CHAR BuiltinLastName[48];
    ULONG64 BrkAddress;
    ULONG BrkOkCount;
    ULONG DrvStructSize;
    ULONG64 Ent0No;
    ULONG64 Ent0P0;
    ULONG64 Ent0P1;
    ULONG64 Ent0P2;
    ULONG64 Ent1No;
    ULONG64 Ent1P0;
    ULONG64 Ent1P1;
    ULONG64 Ent1P2;
    ULONG EntryCount;
    ULONG64 BrkDbg0;
    ULONG64 BrkDbg1;
    ULONG64 BrkDbg2;
    ULONG64 BrkDbg3;
    ULONG64 BrkDbg4;
    ULONG64 BrkDbg5;
    ULONG BrkDumpCount;
    ULONG BrkRejectCount;
    ULONG64 BrkLastBad;
    ULONG BrkInitStatus;
    ULONG64 ElfCopied;
    ULONG64 ElfViewSize;
    ULONG ElfSegStatus[LX_ELF_MAX_SEGMENTS];
    ULONG ThreadStatus;
    ULONG StackMapStatus;
    ULONG64 StackBase;
    ULONG64 ThreadHandle;
    ULONG64 SyscallCount;
    ULONG64 LastSyscallNo;
    ULONG64 SyscallHandler;
    ULONG ResumeStatus;
    ULONG PrevSuspendCount;
    ULONG64 ThreadExitCount;
    ULONG64 ProcessExitCount;
    ULONG64 ExceptionCount;
    ULONG64 ProcessTerminateCount;
    ULONG64 ContextDump[64];
    ULONG64 ArgsDump[8];
    ULONG64 SyscallHistory[32];
    ULONG SyscallHistoryCount;
    ULONG PoolStatus;
    ULONG64 PoolBase;
    ULONG64 BrkCurrent;
    ULONG64 MmapCurrent;
    UCHAR WriteBuffer[512];
    ULONG WriteLength;
    ULONG WriteCount;
    ULONG ExitCalled;
    ULONG Pad1;
    ULONG64 ExitCode;
    ULONG64 LastSyscallResult;
    ULONG StackSetupStatus;
    ULONG Pad2;
    ULONG64 ExceptionDump[8];
    ULONG64 FsBaseAfter;
    ULONG ArchPrctlCalls;
    ULONG64 WriteDebug[8];
    ULONG WriteStatus;
    ULONG64 WriteContext[64];
    ULONG WriteFd;
    ULONG64 ContextRdx;
    ULONG GetContextStatus;
    ULONG OpenCount;
    ULONG LastOpenFd;
    ULONG64 LastOpenStatus;
    CHAR LastOpenPath[128];
    ULONG64 ReadCount;
    ULONG64 LastReadStatus;
    CHAR LastNtPath[260];
    ULONG SelfTestSystemRoot;
    ULONG SelfTestGlobal;
    ULONG SelfTestDosDevices;
    ULONG64 ReadDebug[12];
    ULONG GetDentsCount;
    ULONG64 GetDentsStatus;
    ULONG64 GetDentsBytes;
    CHAR LastDirectoryPath[260];
    ULONG64 StatCount;
    ULONG64 LastStatStatus;
    LONG64 LastStatSize;
    ULONG LastStatMode;
    CHAR LastStatPath[128];
    ULONG64 StatDebug[12];
    CHAR SlotText[8][48];
    ULONG64 SeekCount;
    ULONG64 LastSeekResult;
    ULONG PicoProcessObjectSet;
    ULONG64 ProbeMagicWritten;
    ULONG64 ProbeMagicReadback;
    ULONG ProbeMagicOk;
    ULONG MmapCount;
    ULONG64 LastMmapAddress;
    ULONG64 LastMmapStatus;
    ULONG64 MmapDebug[16];
    ULONG64 MmapContext[40];
    UCHAR MmapBytes[16];
    ULONG64 TlsBlockBase;
    ULONG64 TlsBlockSize;
    ULONG TlsSetupDone;
    ULONG64 TlsHeadStatus;
    ULONG64 TlsDataStatus;
    ULONG64 TlsHeadAddr;
    ULONG64 TlsCopyAttempted;
    ULONG64 TlsCopySrc;
    ULONG64 TlsCopyLen;
    ULONG64 TlsCopyStatus;
    ULONG64 TlsEntered;
    ULONG64 TlsInStubBase;
    ULONG64 TlsInStats;
    ULONG64 TlsInLibsUsed;
    ULONG64 TlsInLibsMemsz;
    ULONG64 TlsInLibsBase;
    ULONG64 TlsCallMark;
    ULONG64 TlsInTarget;
    ULONG64 FlagAddrUsed;
    ULONG64 FsBaseAfterSet;
    ULONG64 FsPatchedThread;
    ULONG64 FsPatchedValue;
    ULONG64 FsPatchFault;
    ULONG64 StubBytes1;
    ULONG64 StubBytes3;
    ULONG64 StubBytes0;
    ULONG64 GotEnterTls;
    ULONG64 GotPreWrite;
    ULONG64 GotPostWrite;
    ULONG64 GotArchAfterTls;
    ULONG64 StubBytes;
    ULONG64 GotArch;
    ULONG64 GotDump[8];
    ULONG64 GotReadStatus;
    ULONG64 StubReadStatus;
    ULONG64 GotReadAfterStatus;
    ULONG64 ElfExpMagic;
    ULONG64 ElfBackMagic;
    ULONG64 ElfIarrayStatus;
    ULONG64 MmapRaw[8];
    ULONG64 PoolTouchPages;
    ULONG64 BrkProbe[8];
    ULONG64 BrkRegionBase;
    ULONG64 BrkRegionSize;
    ULONG64 BrkRegionStatus;
    ULONG64 BrkCommitStatus;
    ULONG64 BrkCommitBase;
    ULONG64 BrkCommitSize;
    ULONG64 ElfIarrayValue;
    ULONG64 ElfSecureValue;
    ULONG64 ElfBackVaddr;
    ULONG ElfBackStatus;
    ULONG ElfBackSize;
    ULONG64 ArchArg0;
    ULONG64 ArchArg1;
    ULONG64 ArchArg2;
    ULONG64 ArchArg3;
    ULONG64 ArchArg4;
    ULONG64 ArchArg5;
    ULONG64 FsSetAttempt;
    ULONG64 FsSetAddr;
    ULONG64 FsSetCalled;
    ULONG64 ArchCurThread;
    ULONG64 ArchPicoThread;
    ULONG64 ArchThreadSame;
    ULONG64 ArchCurProcess;
    ULONG64 StubViewSize;
    ULONG64 TlsProbe0;
    ULONG64 TlsProbe10;
    ULONG64 TlsProbe28;
    ULONG64 TlsProbe0St;
    ULONG64 TlsProbe10St;
    ULONG64 Kthread678;
    ULONG64 Kthread680;
    ULONG64 Kthread678After;
    ULONG64 Kthread678Patched;
    ULONG64 ExitMsr;
    ULONG64 ExitKthread678;
    ULONG64 ExitKthread74;
    ULONG64 ExitThreadPtr;
    ULONG64 ExitTlsLive;
    ULONG64 PreResumeFs;
    ULONG64 FsRestoreCount;
    ULONG64 FsRestoreFault;
    ULONG64 ExcCode;
    ULONG64 ExcAddress;
    ULONG64 ExcMsr;
    ULONG64 ExcArg0;
    ULONG64 ExcArg1;
    ULONG64 ExcArg2;
    ULONG64 ExcAddrSeq[4];
    ULONG64 ExitTermStatus;
    ULONG64 FsUserValue;
    ULONG64 FsUserMarker;
    ULONG64 ExcContextStatus;
    ULONG64 ExcCtxRip;
    ULONG64 ExcCtxRsp;
    ULONG64 ExcCtxRax;
    ULONG64 ExcCtxRdi;
    ULONG64 ExcTrapFrame;
    ULONG64 FsSetTlsLive;
    ULONG64 UserFsBefore;
    ULONG64 UserFsAfter;
    ULONG64 ExcFrameWords[10];
    ULONG64 ExcTailWords[8];
    ULONG64 FsAddrRedirected;
    ULONG64 TlsPoolBase;
    ULONG64 TlsSectionStatus;
    ULONG64 TlsViewStatus;
    ULONG64 TlsInElfBss;
    ULONG64 FsAutoSetDone;
    ULONG64 FsBaseAutoSet;
    ULONG64 FsSelfImplemented;
    ULONG64 FsSyscallRefreshes;
    ULONG64 FsSyscallRefreshFault;
    ULONG64 DispatchStackFirst;
    ULONG64 DispatchStack5;
    ULONG64 MsrLstarFirst;
    ULONG64 MsrSfmaskFirst;
    ULONG64 MsrEferFirst;
    ULONG64 MsrLstar5;
    ULONG64 MsrSfmask5;
    ULONG64 MsrEfer5;
    ULONG64 StackInElf;
    ULONG64 Irql1;
    ULONG64 Irql3;
    ULONG64 Irql5;
    ULONG64 K24a1;
    ULONG64 K24a5;
    LONG K1e4_1;
    LONG K1e4_5;
    ULONG64 TrapGdtWrites;
    ULONG64 TrapGdtFault;
    ULONG64 ExcPteVa;
    ULONG64 ExcPteValue;
    ULONG64 ExcCodeBytes;
    ULONG64 FsSetOk;
    ULONG64 FsSetFault;
    ULONG64 FlagFromScanUsed;
    ULONG64 FlagFromBase;
    ULONG64 ScanFound;
    ULONG64 ScanFlagDisp;
    ULONG64 ScanRoutinesDisp;
    ULONG64 ScanReached;
    ULONG64 ScanTried;
    ULONG64 RegAtExport;
    ULONG64 RegAtNtos;
    ULONG64 RegAtRegisterEntry;
    UCHAR RegRawBytes[64];
    ULONG64 RegFnAddr;
    ULONG64 RegPtrAddr;
    ULONG64 RegExportAtRegister;
    ULONG64 RegNtosAtRegister;
    ULONG64 ScanFault;
    ULONG64 FlgAddrFromScan;
    ULONG64 RtnAddrFromScan;
    ULONG LibTlsOffset[4];
    ULONG64 LibTlsMemSize[4];
    ULONG64 LibTlsAllocated[4];
    ULONG64 TpoffCount[4];
    ULONG64 TpoffApplied[4];
    ULONG LibRelrCount[4];
    ULONG LibRelrApplied[4];
    ULONG64 InterpLoadStatus;
    ULONG64 InterpBase;
    ULONG64 LdsoSelfBoot;
    ULONG InterpRelaCount;
    ULONG InterpRelaApplied;
    ULONG InterpRelrCount;
    ULONG InterpRelrApplied;
    ULONG64 InterpEntry;
    ULONG64 AtPhdr;
    ULONG64 AtPhnum;
    ULONG64 FileMmapFail[4];
    ULONG64 FileMapTrace[28];
    ULONG FileMapTraceCount;
} LX_QUERY_RESULT;

DRIVER_INITIALIZE DriverEntry;
DRIVER_UNLOAD LxrunUnload;

static PDEVICE_OBJECT g_DeviceObject = NULL;
static PVOID g_PsRegisterPicoProvider = NULL;
static ULONG64 g_NtosBase = 0;
static ULONG64 g_GotDump[8];
static ULONG64 g_GotArch = 0;
static ULONG64 g_StubBytes = 0;
static ULONG64 g_GotArchAfterTls = 0;
static ULONG64 g_GotPostWrite = 0;
static ULONG64 g_GotPreWrite = 0;
static ULONG64 g_GotEnterTls = 0;
static ULONG64 g_StubBytes0 = 0;
static ULONG64 g_StubBytes3 = 0;
static ULONG64 g_StubBytes1 = 0;
static ULONG g_GotReadStatus = 0xFFFFFFFFu;
static ULONG g_StubReadStatus = 0xFFFFFFFFu;
static ULONG g_GotReadAfterStatus = 0xFFFFFFFFu;
static ULONG64 g_ElfExpMagic = 0;
static ULONG64 g_ElfIarrayStatus = 0;
static ULONG64 g_ElfIarrayValue = 0;
static ULONG64 g_ElfSecureValue = 0;
static ULONG g_ProtectEnable = 0;
static ULONG g_PoolTouchStatus = 0;
static ULONG g_MmapTouchPages = 0;
static ULONG64 g_BrkCommitStatus = 0;
static ULONG64 g_BrkRegionBase = 0;
static ULONG64 g_BrkRegionSize = 0;
static ULONG64 g_BrkRegionStatus = 0;
static ULONG64 g_ParseDbgMinVaddr = 0;
static ULONG64 g_ParseDbgImageSize = 0;
static ULONG64 g_ParseDbgDynOff = 0;
static ULONG64 g_ParseDbgStrTab = 0;
static ULONG64 g_ParseTags[32] = {0};
static ULONG64 g_ParseTags2[8] = {0};
static ULONG64 g_BrkProbe[8] = {0,0,0,0,0,0,0,0};
static ULONG64 g_BrkCommitBase = 0;
static ULONG64 g_BrkCommitSize = 0;
static ULONG64 g_MmapRaw[8] = {0xAAAA0001ull,0xAAAA0002ull,0xAAAA0003ull,0xAAAA0004ull,0xAAAA0005ull,0xAAAA0006ull,0xAAAA0007ull,0xAAAA0008ull};
static ULONG64 g_ElfBackMagic = 0;
static ULONG64 g_ElfBackVaddr = 0;
static ULONG64 g_ArchArg0 = 0;
static ULONG64 g_ArchArg1 = 0;
static ULONG64 g_ArchArg2 = 0;
static ULONG64 g_ArchArg3 = 0;
static ULONG64 g_ArchArg4 = 0;
static ULONG64 g_ArchArg5 = 0;
static ULONG g_ElfBackStatus = 0xFFFFFFFFu;
static ULONG g_ElfBackSize = 0;
static ULONG g_NtosFoundNameLen = 0;
static UCHAR g_NtosFoundName[16];
static ULONG64 g_NtosEntryRaw[12];
static ULONG g_RegisterStatus = 0xFFFFFFFFu;
static ULONG g_RegisterStatus2 = 0xFFFFFFFFu;
static ULONG g_OldFlag = 0xFFFFFFFFu;
static ULONG64 g_FlagAddr = 0;
static ULONG64 g_CreatePicoFn = 0;
static ULONG64 g_LastPicoHandle = 0;
static PEPROCESS g_PicoProcessObject = NULL;
static PETHREAD g_PicoThreadObject = NULL;
static ULONG64 g_ArchCurThread = 0;
static ULONG64 g_ArchPicoThread = 0;
static ULONG64 g_ArchThreadSame = 0;
static ULONG64 g_ArchCurProcess = 0;
static ULONG64 g_TlsProbe0 = 0;
static ULONG64 g_TlsProbe10 = 0;
static ULONG64 g_TlsProbe28 = 0;
static ULONG g_TlsProbe0St = 0xFFFFFFFFu;
static ULONG g_TlsProbe10St = 0xFFFFFFFFu;
static ULONG64 g_Kthread678 = 0;
static ULONG64 g_Kthread680 = 0;
static ULONG64 g_Kthread678After = 0;
static ULONG64 g_Kthread678Patched = 0;
static ULONG64 g_ExitMsr = 0;
static ULONG64 g_ExitKthread678 = 0;
static ULONG64 g_ExitKthread74 = 0;
static ULONG64 g_ExitThreadPtr = 0;
static ULONG64 g_ExitTlsLive = 0;
static ULONG64 g_PreResumeFs = 0;
static ULONG g_ExitTermStatus = 0xFFFFFFFFu;
static ULONG64 g_FsUserValue = 0;
static ULONG64 g_FsUserMarker = 0;
static ULONG64 g_FsSetTlsLive = 0;
static ULONG64 g_UserFsBefore = 0;
static ULONG64 g_UserFsAfter = 0;
static ULONG g_FsAddrRedirected = 0;
static ULONG64 g_TlsPoolBase = 0;
static ULONG g_TlsSectionStatus = 0xFFFFFFFFu;
static ULONG g_TlsViewStatus = 0xFFFFFFFFu;
static ULONG g_TlsInElfBss = 0;
static ULONG g_FsAutoSetDone = 0;
static ULONG64 g_FsBaseAutoSet = 0;
static ULONG g_FsSelfImplemented = 0;
static ULONG64 g_FsSyscallRefreshes = 0;
static ULONG g_FsSyscallRefreshFault = 0;
static ULONG64 g_DispatchStackSeq[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
static ULONG64 g_DispatchStackFirst = 0;
static ULONG64 g_DispatchStack5 = 0;
static ULONG64 g_MsrLstarFirst = 0;
static ULONG64 g_MsrSfmaskFirst = 0;
static ULONG64 g_MsrEferFirst = 0;
static ULONG64 g_MsrLstar5 = 0;
static ULONG64 g_MsrSfmask5 = 0;
static ULONG64 g_MsrEfer5 = 0;
static ULONG g_StackInElf = 0;
static ULONG64 g_Irql1 = 0;
static ULONG64 g_Irql3 = 0;
static ULONG64 g_Irql5 = 0;
static ULONG64 g_K24a1 = 0;
static ULONG64 g_K24a5 = 0;
static LONG g_K1e4_1 = 0;
static LONG g_K1e4_5 = 0;
static ULONG64 g_TrapGdtWrites = 0;
static ULONG g_TrapGdtFault = 0;
static ULONG64 g_ExcPteVa = 0;
static ULONG64 g_ExcPteValue = 0;
static ULONG64 g_ExcCodeBytes = 0;
static PVOID LxFindKernelExport(PCWSTR Name);
static ULONG g_LastPicoStatus = 0xFFFFFFFFu;
static ULONG g_ParentHandleStatus = 0xFFFFFFFFu;
static ULONG64 g_ElfBase = 0;
static ULONG g_ElfStatus = 0xFFFFFFFFu;
static ULONG g_ElfMapStatus = 0xFFFFFFFFu;
static ULONG g_ElfSegStatus[LX_ELF_MAX_SEGMENTS];
static ULONG64 g_ElfCopiedTotal = 0;
static ULONG64 g_ElfViewSize = 0;
static volatile ULONG64 g_SyscallCount = 0;
static ULONG g_SyscallFuseTripped = 0;
static volatile ULONG64 g_LastContext = 0;
static volatile ULONG64 g_LastSyscallNo = 0;
static volatile ULONG64 g_SyscallHandlerAddr = 0;
static ULONG64 g_PicoContext = 0;
static ULONG64 g_ElfEntry = 0;
static ULONG g_SkipNeededLibs = 0;
static ULONG g_LdsoSelfBoot = 1;
static ULONG64 g_InterpLoadStatus = 0;
static ULONG64 g_InterpBaseProbe = 0;
static ULONG g_InterpRelaCount = 0;
static ULONG g_InterpRelaApplied = 0;
static ULONG g_InterpRelrCount = 0;
static ULONG g_InterpRelrApplied = 0;
static ULONG g_TlsRegMode = 1;
static ULONG g_LibStage = 0;
static ULONG g_LibStopAfterMap = 0;
static ULONG g_LibStopBeforeOpen = 0;
static ULONG64 g_LdsoEntry = 0;
static ULONG g_LdsoExecEnable = 1;
static ULONG g_StackTouchPages = 0;
static ULONG64 g_StackTouchFault = 0;
static ULONG g_ExitSuspended = 0;
static ULONG64 g_LdsoBase = 0;
static ULONG g_LdsoReadProbe = 0;
static LX_ELF_LOAD g_ElfLoad;
static LX_ELF_DYNAMIC_INFO g_ElfDynamic;
static LX_RELOC_STATS g_RelocStats;
static LX_SYMBOL_INFO g_SymbolInfo;
static LX_STUB_STATS g_StubStats;
static LX_LIB_STATS g_LibStats;
static LX_GLOBAL_TABLE g_GlobalSymbols;
static LX_BUILTIN_STATS g_BuiltinStats;
static ULONG g_LastRelocKernelStatus = 0;
static ULONG64 g_CreatePicoThreadFn = 0;
static ULONG64 g_StackBase = 0;
static ULONG g_GlobalLibIndex = 0;
volatile ULONG64 g_TlsBlockBase = 0;
static volatile ULONG64 g_FsRestoreCount = 0;
static volatile ULONG64 g_FsRestoreFault = 0;
volatile ULONG64 g_TlsBlockSize = 0;
static ULONG g_TlsSetupDone = 0;
volatile ULONG64 g_TlsHeadStatus = 0;
volatile ULONG64 g_TlsDataStatus = 0;
volatile ULONG64 g_TlsHeadAddr = 0;
volatile ULONG64 g_TlsCopyAttempted = 0;
volatile ULONG64 g_TlsCopySrc = 0;
volatile ULONG64 g_TlsCopyLen = 0;
volatile ULONG64 g_TlsCopyStatus = 0;
volatile ULONG64 g_TlsEntered = 0;
volatile ULONG64 g_TlsCallMark = 0;
volatile ULONG64 g_FsSetAttempt = 0;
volatile ULONG64 g_FsSetAddr = 0;
volatile ULONG64 g_FsSetCalled = 0;
volatile ULONG64 g_FsSetFault = 0;
volatile ULONG64 g_FsPatchFault = 0;
volatile ULONG64 g_FsPatchedValue = 0;
volatile ULONG64 g_FsPatchedThread = 0;
volatile ULONG64 g_FsSetOk = 0;
volatile ULONG64 g_FsBaseAfterSet = 0;
volatile ULONG64 g_ScanTried = 0;
volatile ULONG64 g_RegFnAddr = 0;
volatile ULONG64 g_RegPtrAddr = 0;
volatile ULONG64 g_RegExportAtRegister = 0;
volatile ULONG64 g_RegNtosAtRegister = 0;
volatile ULONG64 g_ScanFound = 0;
volatile ULONG64 g_ScanFlagDisp = 0;
volatile ULONG64 g_ScanRoutinesDisp = 0;
volatile LONG g_FlagRipDisp = 0;
volatile LONG g_RoutinesRipDisp = 0;
volatile ULONG64 g_FlagAddrUsed = 0;
volatile ULONG64 g_FlagFromScanUsed = 0;
volatile ULONG64 g_FlagFromBase = 0;
volatile ULONG64 g_ScanReached = 0;
volatile ULONG64 g_ScanFault = 0;
volatile ULONG64 g_FlgAddrFromScan = 0;
volatile ULONG64 g_RtnAddrFromScan = 0;
volatile ULONG64 g_TlsInStubBase = 0;
volatile ULONG64 g_TlsInStats = 0;
volatile ULONG64 g_TlsInLibsUsed = 0;
volatile ULONG64 g_TlsInLibsMemsz = 0;
volatile ULONG64 g_TlsInLibsBase = 0;
volatile ULONG64 g_TlsInTarget = 0;
static ULONG64 g_DiagGlobalSinm = 0;
static ULONG64 g_DiagMainGot = 0;
static ULONG g_ThreadStatus = 0xFFFFFFFFu;
static ULONG g_StackMapStatus = 0xFFFFFFFFu;
static ULONG g_StackMapRetry = 0;
static ULONG64 g_ThreadHandle = 0;
static ULONG64 g_ResumeThreadFn = 0;
static ULONG64 g_SuspendThreadFn = 0;
static ULONG64 g_TerminateThreadFn = 0;
static ULONG g_ResumeStatus = 0xFFFFFFFFu;
static ULONG g_PrevSuspendCount = 0xFFFFFFFFu;
static volatile ULONG64 g_ThreadExitCount = 0;
static volatile ULONG64 g_ProcessExitCount = 0;
static volatile ULONG64 g_ExceptionCount = 0;
static volatile ULONG64 g_ProcessTerminateCount = 0;
static ULONG64 g_ContextDump[64];
static ULONG64 g_ArgsDump[8];
static ULONG64 g_SyscallHistory[32];
static ULONG g_SyscallHistoryCount = 0;

#define LX_POOL_SIZE 0x01000000ull
#define LX_PARAM_BASE 0x140

static ULONG g_PoolStatus = 0xFFFFFFFFu;
static ULONG64 g_PoolBase = 0;
static ULONG64 g_PoolSize = 0;
static ULONG64 g_BrkCurrent = 0;
static ULONG g_BrkOk = 0;
static ULONG g_BrkReject = 0;
static ULONG64 g_BrkLastBad = 0;
static ULONG64 g_BrkDebug[8];
static ULONG g_BrkDumpCount = 0;
static ULONG64 g_EntryDump[8][4];
static ULONG64 g_TraceRing[64];
static ULONG64 g_WritevFd = 0;
static ULONG64 g_WritevCnt = 0;
static ULONG64 g_WritevBase = 0;
static ULONG64 g_WritevStatus = 0;
static ULONG64 g_WritevParams0 = 0;
static ULONG64 g_WritevParams1 = 0;
static ULONG64 g_WritevParams2 = 0;
static ULONG64 g_WritevIovBase = 0;
static ULONG64 g_WritevIovLen = 0;
static ULONG64 g_WritevProbe[8];
static ULONG64 g_WritevParams7 = 0;
static ULONG64 g_WritevParams6 = 0;
static ULONG64 g_WritevParams5 = 0;
static ULONG64 g_WritevParams4 = 0;
static ULONG64 g_WritevParams3 = 0;
static ULONG64 g_TraceIdx = 0;
static ULONG64 g_TraceTotal = 0;
static ULONG64 g_FuseTripped = 0;
static ULONG g_EntryCount = 0;
static ULONG64 g_MmapCurrent = 0;
static ULONG g_MmapCount = 0;
static ULONG64 g_LastMmapAddress = 0;
static ULONG64 g_LastMmapStatus = 0;
static ULONG64 g_MmapDebug[16];
static ULONG64 g_MmapContext[40];
static UCHAR g_MmapBytes[16];
static ULONG g_MmapContextDone = 0;
static UCHAR g_WriteBuffer[512];
static ULONG g_WriteLength = 0;
static ULONG g_WriteCount = 0;
static ULONG64 g_ExitCode = 0;
static ULONG g_ExitCalled = 0;
static ULONG64 g_LastSyscallResult = 0;
static ULONG64 g_SetDescriptorBaseFn = 0;
static ULONG64 g_FsBaseAfter = 0;
static ULONG g_ArchPrctlCalls = 0;
static ULONG64 g_WriteDebug[8];
static ULONG g_WriteStatus = 0xFFFFFFFFu;
static ULONG g_WriteFd = 0xFFFFFFFFu;
static ULONG64 g_GetContextFn = 0;
static ULONG64 g_ContextRdx = 0;
static ULONG g_GetContextStatus = 0xFFFFFFFFu;

#define LX_SYS_READ 0
#define LX_SYS_WRITE 1
#define LX_SYS_MMAP 9
#define LX_SYS_BRK 12
#define LX_SYS_EXIT 60
#define LX_SYS_ARCH_PRCTL 158
#define LX_SYS_SET_TID_ADDRESS 218
#define LX_SYS_EXIT_GROUP 231
#define LX_SYS_PREAD64 17
#define LX_SYS_OPEN 2
#define LX_SYS_CLOSE 3
#define LX_SYS_STAT 4
#define LX_SYS_FSTAT 5
#define LX_SYS_LSTAT 6
#define LX_SYS_LSEEK 8
#define LX_SYS_IOCTL 16
#define LX_SYS_ACCESS 21
#define LX_SYS_OPENAT 257

#define LX_MAX_FD 64

typedef struct _LX_FD_ENTRY
{
    HANDLE Handle;
    ULONG OpenFlags;
    ULONG64 Offset;
    ULONG64 DirectoryCursor;
    CHAR LinuxPath[260];
    BOOLEAN Used;
    BOOLEAN IsDirectory;
} LX_FD_ENTRY;

typedef struct _LX_LINUX_DIRENT64
{
    ULONG64 Inode;
    LONG64 Offset;
    USHORT RecordLength;
    UCHAR Type;
    CHAR Name[1];
} LX_LINUX_DIRENT64;

#define LX_SYS_NEWFSTATAT 262
#define LX_SYS_GETDENTS64 217
#define LX_SYS_STATX 332
#define LX_SYS_AT_FDCWD 0xFFFFFF9Cu

#define LX_SYS_GETCWD 79
#define LX_SYS_READLINK 89
#define LX_SYS_UNAME 63
#define LX_SYS_GETUID 102
#define LX_SYS_GETGID 104
#define LX_SYS_GETEUID 107
#define LX_SYS_GETEGID 108
#define LX_SYS_GETPID 39
#define LX_SYS_GETPPID 110
#define LX_SYS_GETTID 186
#define LX_SYS_SET_ROBUST_LIST 273
#define LX_SYS_GETTIMEOFDAY 96
#define LX_SYS_CLOCK_GETTIME 228
#define LX_SYS_TIME 201
#define LX_SYS_SYSINFO 99
#define LX_SYS_GETRUSAGE 98
#define LX_SYS_SCHED_YIELD 24
#define LX_SYS_RT_SIGACTION 13
#define LX_SYS_RT_SIGPROCMASK 14
#define LX_SYS_RT_SIGRETURN 15
#define LX_SYS_SIGALTSTACK 131
#define LX_SYS_FUTEX 202
#define LX_SYS_GETRLIMIT 97
#define LX_SYS_PRCTL 157
#define LX_SYS_MADVISE 28
#define LX_SYS_NANOSLEEP 35
#define LX_SYS_MPROTECT 10
#define LX_SYS_MUNMAP 11
#define LX_SYS_FCNTL 72
#define LX_SYS_DUP 32
#define LX_SYS_DUP2 33
#define LX_SYS_PIPE 22
#define LX_SYS_SCHED_GETAFFINITY 204
#define LX_SYS_GETRANDOM 318
#define LX_SYS_READLINKAT 267
#define LX_SYS_CLOCK_GETRES 229
#define LX_SYS_TIMES 100
#define LX_SYS_UMASK 95
#define LX_SYS_FSYNC 74
#define LX_SYS_FDATASYNC 75
#define LX_SYS_SYNC 162
#define LX_SYS_FLOCK 73
#define LX_SYS_MKDIR 83
#define LX_SYS_MKDIRAT 258
#define LX_SYS_RMDIR 84
#define LX_SYS_UNLINK 87
#define LX_SYS_UNLINKAT 263
#define LX_SYS_RENAME 82
#define LX_SYS_RENAMEAT 264
#define LX_SYS_KILL 62
#define LX_SYS_TGKILL 234
#define LX_SYS_PAUSE 34
#define LX_SYS_ALARM 37
#define LX_SYS_RT_SIGPENDING 127
#define LX_SYS_RT_SIGSUSPEND 130
#define LX_SYS_RT_SIGTIMEDWAIT 128
#define LX_SYS_EPOLL_CREATE 213
#define LX_SYS_EPOLL_CTL 233
#define LX_SYS_EPOLL_WAIT 232
#define LX_SYS_EVENTFD 284
#define LX_SYS_EPOLL_CREATE1 291
#define LX_SYS_EVENTFD2 290
#define LX_SYS_STATFS 137
#define LX_SYS_FSTATFS 138
#define LX_SYS_READV 19
#define LX_SYS_WRITEV 20
#define LX_SYS_SENDTO 44
#define LX_SYS_RECVFROM 45
#define LX_SYS_SOCKET 41
#define LX_SYS_CONNECT 42
#define LX_SYS_SHUTDOWN 48
#define LX_SYS_SETSOCKOPT 54
#define LX_SYS_GETSOCKOPT 55
#define LX_SYS_CLONE 56
#define LX_SYS_FORK 57
#define LX_SYS_VFORK 58
#define LX_SYS_EXECVE 59
#define LX_O_ACCMODE 3u
#define LX_O_CREAT 0x40u
#define LX_O_EXCL 0x80u
#define LX_O_TRUNC 0x200u
#define LX_O_DIRECTORY 0x10000u
#define LX_AT_FDCWD ((ULONG64)0xFFFFFFFFFFFFFF9Cull)

static LX_FD_ENTRY g_FdTable[LX_MAX_FD];
static ULONG g_OpenCount = 0;
static ULONG64 g_LastOpenStatus = 0xFFFFFFFFu;
static CHAR g_LastOpenPath[128];
static ULONG g_LastOpenFd = 0xFFFFFFFFu;
static ULONG64 g_ReadCount = 0;
static ULONG64 g_LastReadStatus = 0xFFFFFFFFu;
static CHAR g_LastNtPath[260];
static ULONG g_SelfTestSystemRoot = 0xFFFFFFFFu;
static ULONG g_SelfTestGlobal = 0xFFFFFFFFu;
static ULONG g_SelfTestDosDevices = 0xFFFFFFFFu;
static ULONG64 g_ReadDebug[12];
static ULONG64 g_StatDebug[12];
static ULONG64 g_NfaCount = 0;
static ULONG64 g_NfaDirFd = 0;
static ULONG64 g_NfaPath = 0;
static ULONG64 g_NfaRaw0 = 0;
static ULONG64 g_NfaRaw1 = 0;
static ULONG64 g_NfaRaw2 = 0;
static ULONG64 g_NfaRaw3 = 0;
static ULONG64 g_NfaRaw4 = 0;
static ULONG64 g_NfaRaw5 = 0;
static ULONG64 g_NfaRaw6 = 0;
static ULONG64 g_NfaRaw7 = 0;
static ULONG64 g_NfaStat = 0;
static ULONG64 g_NfaFlags = 0;
static ULONG64 g_NfaMvStatus = 0;
static ULONG64 g_NfaCopyW0 = 0;
static ULONG64 g_NfaCopyStr = 0;
static ULONG64 g_NfaLen = 0;
static ULONG64 g_NfaOpenFd = 0;
static ULONG64 g_SeekCount = 0;
static ULONG64 g_LastSeekResult = 0;
static ULONG g_GetDentsCount = 0;
static ULONG64 g_GetDentsStatus = 0xFFFFFFFFu;
static ULONG64 g_GetDentsBytes = 0;
static ULONG64 g_ProbeMagicWritten = 0;
static ULONG64 g_ProbeMagicReadback = 0;
static ULONG g_ProbeMagicOk = 0;
static CHAR g_DirCache[4096];
static ULONG g_DirCacheLen = 0;
static ULONG64 g_DirCacheUserAddr = 0;
static CHAR g_LastDirectoryPath[260];
static ULONG64 g_StatCount = 0;
static ULONG64 g_LastStatStatus = 0xFFFFFFFFu;
static LONG64 g_LastStatSize = 0;
static ULONG g_LastStatMode = 0;
static CHAR g_LastStatPath[128];

static ULONG64 g_WriteContext[64];
static ULONG g_WriteContextDone = 0;

typedef struct _LX_LINUX_STAT
{
    ULONG64 Device;
    ULONG64 Inode;
    ULONG64 LinkCount;
    ULONG Mode;
    ULONG UserId;
    ULONG GroupId;
    ULONG Pad0;
    ULONG64 DeviceType;
    LONG64 Size;
    LONG64 BlockSize;
    LONG64 Blocks;
    LONG64 AccessSeconds;
    ULONG64 AccessNanoseconds;
    LONG64 ModifySeconds;
    ULONG64 ModifyNanoseconds;
    LONG64 ChangeSeconds;
    ULONG64 ChangeNanoseconds;
    ULONG64 Reserved[3];
} LX_LINUX_STAT;

typedef struct _LX_LINUX_UTSNAME
{
    CHAR SysName[65];
    CHAR NodeName[65];
    CHAR Release[65];
    CHAR Version[65];
    CHAR Machine[65];
    CHAR DomainName[65];
} LX_LINUX_UTSNAME;

typedef struct _LX_FILE_DISPOSITION_INFORMATION
{
    BOOLEAN DeleteFile;
} LX_FILE_DISPOSITION_INFORMATION;

typedef struct _LX_FILE_RENAME_INFORMATION
{
    BOOLEAN ReplaceIfExists;
    HANDLE RootDirectory;
    ULONG FileNameLength;
    WCHAR FileName[1];
} LX_FILE_RENAME_INFORMATION;

typedef struct _LX_FILE_BASIC_INFORMATION
{
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    ULONG FileAttributes;
} LX_FILE_BASIC_INFORMATION;

typedef struct _LX_LINUX_STATFS
{
    LONG64 Type;
    LONG64 BlockSize;
    ULONG64 Blocks;
    ULONG64 BlocksFree;
    ULONG64 BlocksAvailable;
    ULONG64 Files;
    ULONG64 FilesFree;
    LONG64 FileSystemId;
    LONG64 NameLength;
    LONG64 FragmentSize;
    LONG64 MountFlags;
    LONG64 Spare[4];
} LX_LINUX_STATFS;

typedef struct _LX_IOVEC
{
    ULONG64 Base;
    ULONG64 Length;
} LX_IOVEC;

static LONG64 LxWindowsTimeToUnix(LARGE_INTEGER TimeValue)
{
    const LONGLONG EpochDelta = 116444736000000000LL;
    LONGLONG value = TimeValue.QuadPart;

    if (value < EpochDelta)
    {
        return 0;
    }

    return (value - EpochDelta) / 10000000LL;
}

typedef struct _LX_LINUX_TIMEVAL
{
    LONG64 Seconds;
    LONG64 Microseconds;
} LX_LINUX_TIMEVAL;

typedef struct _LX_LINUX_TIMESPEC
{
    LONG64 Seconds;
    LONG64 Nanoseconds;
} LX_LINUX_TIMESPEC;

static VOID LxGetUnixTimeval(LX_LINUX_TIMEVAL *Timeval)
{
    const LONGLONG EpochDelta = 116444736000000000LL;
    LARGE_INTEGER systemTime;
    LONGLONG value;

    KeQuerySystemTime(&systemTime);
    value = systemTime.QuadPart;

    if (value < EpochDelta)
    {
        Timeval->Seconds = 0;
        Timeval->Microseconds = 0;
        return;
    }

    value -= EpochDelta;
    Timeval->Seconds = value / 10000000LL;
    Timeval->Microseconds = (value % 10000000LL) / 10LL;
}

static VOID LxGetUnixTimespec(LX_LINUX_TIMESPEC *Timespec)
{
    const LONGLONG EpochDelta = 116444736000000000LL;
    LARGE_INTEGER systemTime;
    LONGLONG value;

    KeQuerySystemTime(&systemTime);
    value = systemTime.QuadPart;

    if (value < EpochDelta)
    {
        Timespec->Seconds = 0;
        Timespec->Nanoseconds = 0;
        return;
    }

    value -= EpochDelta;
    Timespec->Seconds = value / 10000000LL;
    Timespec->Nanoseconds = (value % 10000000LL) * 100LL;
}

static ULONG64 LxNtStatusToErrno(NTSTATUS Status)
{
    if (Status == STATUS_OBJECT_NAME_NOT_FOUND || Status == STATUS_OBJECT_PATH_NOT_FOUND)
    {
        return (ULONG64)(-2);
    }
    if (Status == STATUS_ACCESS_DENIED)
    {
        return (ULONG64)(-13);
    }
    if (Status == STATUS_INVALID_HANDLE)
    {
        return (ULONG64)(-9);
    }
    if (Status == STATUS_SHARING_VIOLATION)
    {
        return (ULONG64)(-16);
    }
    if (Status == STATUS_DISK_FULL)
    {
        return (ULONG64)(-28);
    }
    if (Status == STATUS_NO_MEMORY)
    {
        return (ULONG64)(-12);
    }
    if (Status == STATUS_INVALID_PARAMETER || Status == STATUS_BUFFER_TOO_SMALL)
    {
        return (ULONG64)(-22);
    }
    if (Status == STATUS_NOT_A_DIRECTORY)
    {
        return (ULONG64)(-20);
    }
    if (Status == STATUS_FILE_IS_A_DIRECTORY)
    {
        return (ULONG64)(-21);
    }
    if (Status == STATUS_OBJECT_NAME_COLLISION)
    {
        return (ULONG64)(-17);
    }

    return (ULONG64)(-5);
}
static ULONG64 g_SlotProbe[8];
static CHAR g_SlotText[8][48];

static void LxProbeSlots(ULONG64 *Parameters)
{
    ULONG s;
    ULONG i;

    RtlZeroMemory(g_SlotProbe, sizeof(g_SlotProbe));
    RtlZeroMemory(g_SlotText, sizeof(g_SlotText));

    for (s = 0; s < 6; s++)
    {
        ULONG64 address = Parameters[s];
        BOOLEAN anyOk = FALSE;

        g_SlotProbe[s] = address;

        if (address < 0x10000 || address >= 0x800000000000ull)
        {
            continue;
        }

        for (i = 0; i < 15; i++)
        {
            CHAR value = 0;

            __try
            {
                ProbeForRead((PVOID)(ULONG_PTR)(address + i), 1, 1);
                value = ((const CHAR *)(ULONG_PTR)address)[i];
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                value = 0;

                if (!anyOk)
                {
                    g_SlotText[s][0] = 0;
                }

                break;
            }

            anyOk = TRUE;

            if (value == 0)
            {
                g_SlotText[s][i] = 0;
                break;
            }

            g_SlotText[s][i] = (value >= 0x20 && value <= 0x7E) ? value : '.';
            g_SlotText[s][i + 1] = 0;
        }
    }
}

static ULONG LxCopyLinuxPath(ULONG64 UserPath, CHAR *KernelPath, ULONG Capacity)
{
    CHAR staging[256];
    ULONG i;
    ULONG limit = Capacity - 1;
    ULONG attempt;

    if (UserPath == 0 || KernelPath == NULL || Capacity < 2)
    {
        return 0;
    }

    if (limit > 250)
    {
        limit = 250;
    }

    KernelPath[0] = 0;

    for (attempt = 0; attempt < 3; attempt++)
    {
        BOOLEAN copied = FALSE;

        LX_APC_STATE pathApc;
        BOOLEAN pathAttached = FALSE;
        if (g_PicoProcessObject != NULL)
        {
            __try
            {
                KeStackAttachProcess(g_PicoProcessObject, (PVOID)&pathApc);
                pathAttached = TRUE;
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                pathAttached = FALSE;
            }
        }
        RtlZeroMemory(staging, sizeof(staging));

        __try
        {
            RtlCopyMemory(staging, (PVOID)(ULONG_PTR)UserPath, 200);
            copied = TRUE;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            copied = FALSE;
        }
        if (pathAttached)
        {
            __try
            {
                KeUnstackDetachProcess((PVOID)&pathApc);
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
            }
        }

        if (!copied)
        {
            continue;
        }

        for (i = 0; i < limit && i < 200; i++)
        {
            CHAR value = staging[i];

            if (value == 0)
            {
                if (i > 0)
                {
                    KernelPath[i] = 0;
                    return i;
                }

                break;
            }

            KernelPath[i] = value;
        }
    }

    KernelPath[0] = 0;
    return 0;
}

static ULONG64 LxFillStat(HANDLE Handle, LX_LINUX_STAT *LinuxStat)
{
    FILE_STANDARD_INFORMATION standardInfo;
    FILE_BASIC_INFORMATION basicInfo;
    LX_FILE_INTERNAL_INFORMATION internalInfo;
    IO_STATUS_BLOCK statusBlock;
    NTSTATUS status;
    ULONG attributes;
    LONGLONG accessTime;
    LONGLONG modifyTime;
    LONGLONG changeTime;

    RtlZeroMemory(LinuxStat, sizeof(*LinuxStat));

    status = ZwQueryInformationFile(Handle, &statusBlock, &standardInfo, sizeof(standardInfo), FileStandardInformation);
    if (!NT_SUCCESS(status))
    {
        return LxNtStatusToErrno(status);
    }

    status = ZwQueryInformationFile(Handle, &statusBlock, &basicInfo, sizeof(basicInfo), FileBasicInformation);
    if (!NT_SUCCESS(status))
    {
        return LxNtStatusToErrno(status);
    }

    status = ZwQueryInformationFile(Handle, &statusBlock, &internalInfo, sizeof(internalInfo), FileInternalInformation);
    if (NT_SUCCESS(status))
    {
        LinuxStat->Inode = (ULONG64)internalInfo.IndexNumber.QuadPart;
    }

    attributes = basicInfo.FileAttributes;
    accessTime = basicInfo.LastAccessTime.QuadPart - 116444736000000000LL;
    modifyTime = basicInfo.LastWriteTime.QuadPart - 116444736000000000LL;
    changeTime = basicInfo.ChangeTime.QuadPart - 116444736000000000LL;

    LinuxStat->Device = 1;
    LinuxStat->LinkCount = standardInfo.NumberOfLinks;
    LinuxStat->Mode = standardInfo.Directory ? (0x4000u | 0555u) : (0x8000u | 0444u);
    if ((attributes & FILE_ATTRIBUTE_READONLY) == 0)
    {
        LinuxStat->Mode |= 0222u;
    }
    LinuxStat->Size = standardInfo.EndOfFile.QuadPart;
    LinuxStat->BlockSize = 4096;
    LinuxStat->Blocks = (standardInfo.AllocationSize.QuadPart + 511) / 512;
    LinuxStat->AccessSeconds = LxWindowsTimeToUnix(basicInfo.LastAccessTime);
    LinuxStat->AccessNanoseconds = accessTime >= 0 ? (ULONG64)(accessTime % 10000000LL) * 100 : 0;
    LinuxStat->ModifySeconds = LxWindowsTimeToUnix(basicInfo.LastWriteTime);
    LinuxStat->ModifyNanoseconds = modifyTime >= 0 ? (ULONG64)(modifyTime % 10000000LL) * 100 : 0;
    LinuxStat->ChangeSeconds = LxWindowsTimeToUnix(basicInfo.ChangeTime);
    LinuxStat->ChangeNanoseconds = changeTime >= 0 ? (ULONG64)(changeTime % 10000000LL) * 100 : 0;

    return 0;
}

static ULONG LxBuildNtPath(const char *LinuxPath, WCHAR *OutBuffer, ULONG OutChars)
{
    static const WCHAR PrefixSlash[] = {L'\\', L'?', L'?', L'\\', 0};
    static const WCHAR LxRoot[] = {L'\\', L'S', L'y', L's', L't', L'e', L'm', L'R', L'o', L'o', L't', L'\\', L'l', L'x', L'r', L'o', L'o', L't', 0};
    static const WCHAR DrivePrefix[] = {L'\\', L'S', L'y', L's', L't', L'e', L'm', L'R', L'o', L'o', L't', 0};
    ULONG index = 0;
    ULONG out = 0;
    BOOLEAN isMntC = FALSE;
    ULONG prefixLength;

    if (LinuxPath == NULL || OutBuffer == NULL || OutChars < 8)
    {
        return 0;
    }

    if (LinuxPath[0] == '/' && LinuxPath[1] == 'm' && LinuxPath[2] == 'n' && LinuxPath[3] == 't' &&
        LinuxPath[4] == '/' && LinuxPath[5] == 'c' && (LinuxPath[6] == '/' || LinuxPath[6] == 0))
    {
        isMntC = TRUE;
        index = 6;
        prefixLength = 0;
        while (DrivePrefix[prefixLength] != 0)
        {
            OutBuffer[out++] = DrivePrefix[prefixLength++];
        }
    }
    else
    {
        prefixLength = 0;
        while (LxRoot[prefixLength] != 0)
        {
            OutBuffer[out++] = LxRoot[prefixLength++];
        }
    }

    (void)PrefixSlash;

    while (LinuxPath[index] != 0 && out + 4 < OutChars)
    {
        CHAR ch = LinuxPath[index++];

        if (ch == '/')
        {
            OutBuffer[out++] = L'\\';
        }
        else
        {
            OutBuffer[out++] = (WCHAR)(UCHAR)ch;
        }
    }

    if (out == 0 || (isMntC && out < 11))
    {
        return 0;
    }

    OutBuffer[out] = 0;
    return out;
}

static NTSTATUS LxQueryExists(const WCHAR *NtPath)
{
    UNICODE_STRING path;
    OBJECT_ATTRIBUTES attributes;
    IO_STATUS_BLOCK statusBlock;
    HANDLE handle = NULL;
    NTSTATUS status;
    ULONG chars = 0;

    while (chars < 259 && NtPath[chars] != 0)
    {
        chars++;
    }

    if (chars == 0)
    {
        return 0xC0000033u;
    }

    path.Buffer = (PWCH)NtPath;
    path.Length = (USHORT)(chars * sizeof(WCHAR));
    path.MaximumLength = (USHORT)((chars + 1) * sizeof(WCHAR));
    InitializeObjectAttributes(&attributes, &path, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);

    status = ZwCreateFile(&handle, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &attributes, &statusBlock, NULL,
                          FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                          FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT, NULL, 0);

    if (NT_SUCCESS(status))
    {
        ZwClose(handle);
    }

    return status;
}

static NTSTATUS LxCreateDirectory(const WCHAR *NtPath, ULONG Mode)
{
    UNICODE_STRING path;
    OBJECT_ATTRIBUTES attributes;
    IO_STATUS_BLOCK statusBlock;
    HANDLE handle = NULL;
    NTSTATUS status;
    ULONG chars = 0;
    LX_FILE_BASIC_INFORMATION basicInfo;

    while (chars < 259 && NtPath[chars] != 0)
    {
        chars++;
    }

    if (chars == 0)
    {
        return 0xC0000033u;
    }

    path.Buffer = (PWCH)NtPath;
    path.Length = (USHORT)(chars * sizeof(WCHAR));
    path.MaximumLength = (USHORT)((chars + 1) * sizeof(WCHAR));
    InitializeObjectAttributes(&attributes, &path, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);

    status = ZwCreateFile(&handle, FILE_LIST_DIRECTORY | FILE_ADD_FILE | SYNCHRONIZE, &attributes,
                          &statusBlock, NULL, FILE_ATTRIBUTE_DIRECTORY,
                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                          FILE_CREATE, FILE_SYNCHRONOUS_IO_NONALERT | FILE_DIRECTORY_FILE, NULL, 0);

    if (!NT_SUCCESS(status))
    {
        return status;
    }

    RtlZeroMemory(&basicInfo, sizeof(basicInfo));
    basicInfo.LastWriteTime.QuadPart = -1;
    basicInfo.ChangeTime.QuadPart = -1;
    basicInfo.CreationTime.QuadPart = -1;
    basicInfo.LastAccessTime.QuadPart = -1;

    ZwSetInformationFile(handle, &statusBlock, &basicInfo, sizeof(basicInfo), FileBasicInformation);
    ZwClose(handle);

    (void)Mode;
    return STATUS_SUCCESS;
}

static NTSTATUS LxRemoveEntry(const WCHAR *NtPath, BOOLEAN IsDirectory)
{
    UNICODE_STRING path;
    OBJECT_ATTRIBUTES attributes;
    IO_STATUS_BLOCK statusBlock;
    HANDLE handle = NULL;
    NTSTATUS status;
    ULONG chars = 0;
    LX_FILE_DISPOSITION_INFORMATION disposition;

    while (chars < 259 && NtPath[chars] != 0)
    {
        chars++;
    }

    if (chars == 0)
    {
        return 0xC0000033u;
    }

    path.Buffer = (PWCH)NtPath;
    path.Length = (USHORT)(chars * sizeof(WCHAR));
    path.MaximumLength = (USHORT)((chars + 1) * sizeof(WCHAR));
    InitializeObjectAttributes(&attributes, &path, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);

    status = ZwCreateFile(&handle, DELETE | SYNCHRONIZE, &attributes, &statusBlock, NULL,
                          FILE_ATTRIBUTE_NORMAL | (IsDirectory ? FILE_ATTRIBUTE_DIRECTORY : 0),
                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                          FILE_OPEN,
                          FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT |
                              (IsDirectory ? FILE_DIRECTORY_FILE : FILE_NON_DIRECTORY_FILE),
                          NULL, 0);

    if (!NT_SUCCESS(status))
    {
        return status;
    }

    RtlZeroMemory(&disposition, sizeof(disposition));
    disposition.DeleteFile = TRUE;

    status = ZwSetInformationFile(handle, &statusBlock, &disposition, sizeof(disposition), FileDispositionInformation);
    ZwClose(handle);

    return status;
}

static NTSTATUS LxRenameEntry(const WCHAR *SourceNtPath, const WCHAR *TargetNtPath, BOOLEAN Replace)
{
    UNICODE_STRING sourcePath;
    OBJECT_ATTRIBUTES attributes;
    IO_STATUS_BLOCK statusBlock;
    HANDLE handle = NULL;
    NTSTATUS status;
    ULONG sourceChars = 0;
    ULONG targetChars = 0;
    ULONG bytesNeeded;
    LX_FILE_RENAME_INFORMATION *renameInfo;

    while (sourceChars < 259 && SourceNtPath[sourceChars] != 0)
    {
        sourceChars++;
    }

    while (targetChars < 259 && TargetNtPath[targetChars] != 0)
    {
        targetChars++;
    }

    if (sourceChars == 0 || targetChars == 0)
    {
        return 0xC0000033u;
    }

    sourcePath.Buffer = (PWCH)SourceNtPath;
    sourcePath.Length = (USHORT)(sourceChars * sizeof(WCHAR));
    sourcePath.MaximumLength = (USHORT)((sourceChars + 1) * sizeof(WCHAR));
    InitializeObjectAttributes(&attributes, &sourcePath, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);

    status = ZwCreateFile(&handle, DELETE | SYNCHRONIZE, &attributes, &statusBlock, NULL,
                          FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                          FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT, NULL, 0);

    if (!NT_SUCCESS(status))
    {
        return status;
    }

    bytesNeeded = sizeof(LX_FILE_RENAME_INFORMATION) + targetChars * sizeof(WCHAR);
    renameInfo = (LX_FILE_RENAME_INFORMATION *)ExAllocatePoolWithTag(NonPagedPool, bytesNeeded, 'nExL');

    if (renameInfo == NULL)
    {
        ZwClose(handle);
        return 0xC000009Au;
    }

    RtlZeroMemory(renameInfo, bytesNeeded);
    renameInfo->ReplaceIfExists = Replace ? TRUE : FALSE;
    renameInfo->RootDirectory = NULL;
    renameInfo->FileNameLength = targetChars * sizeof(WCHAR);
    RtlCopyMemory(renameInfo->FileName, TargetNtPath, targetChars * sizeof(WCHAR));

    status = ZwSetInformationFile(handle, &statusBlock, renameInfo, bytesNeeded, FileRenameInformation);

    ExFreePoolWithTag(renameInfo, 'nExL');
    ZwClose(handle);

    return status;
}

static ULONG g_ReportedUmask = 022u;

static ULONG64 LxOpenFile(const char *LinuxPath, ULONG LinuxFlags, ULONG Mode)
{
    WCHAR ntPathBuffer[260];
    UNICODE_STRING ntPath;
    OBJECT_ATTRIBUTES attributes;
    IO_STATUS_BLOCK statusBlock;
    NTSTATUS status;
    ULONG pathLength;
    ULONG slot;
    ULONG accessMode = LinuxFlags & LX_O_ACCMODE;
    ACCESS_MASK access;
    ULONG share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    ULONG disposition = FILE_OPEN;
    ULONG copyLength;
    ULONG create = (LinuxFlags & LX_O_CREAT) != 0;
    ULONG truncate = (LinuxFlags & LX_O_TRUNC) != 0;
    ULONG options = FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT;

    UNREFERENCED_PARAMETER(Mode);

    g_StatDebug[7] = (ULONG64)LinuxFlags;
    pathLength = LxBuildNtPath(LinuxPath, ntPathBuffer, RTL_NUMBER_OF(ntPathBuffer));
    if (pathLength == 0)
    {
        g_LastOpenStatus = STATUS_INVALID_PARAMETER;
        return (ULONG64)(-22);
    }

    for (copyLength = 0; copyLength < sizeof(g_LastOpenPath) - 1 && LinuxPath[copyLength] != 0; copyLength++)
    {
        g_LastOpenPath[copyLength] = LinuxPath[copyLength];
    }
    g_LastOpenPath[copyLength] = 0;

    if (accessMode == 0)
    {
        access = GENERIC_READ | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    }
    else if (accessMode == 1)
    {
        access = GENERIC_WRITE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    }
    else if (accessMode == 2)
    {
        access = GENERIC_READ | GENERIC_WRITE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    }
    else
    {
        g_LastOpenStatus = STATUS_INVALID_PARAMETER;
        return (ULONG64)(-22);
    }

    if (create && (LinuxFlags & LX_O_EXCL) != 0)
    {
        disposition = FILE_CREATE;
    }
    else if (create)
    {
        disposition = FILE_OPEN_IF;
    }
    else if (truncate)
    {
        disposition = FILE_OVERWRITE;
        if (accessMode == 0)
        {
            g_StatDebug[0] = 0xBAD0BAD0ull;
            g_LastOpenStatus = STATUS_ACCESS_DENIED;
            return (ULONG64)(-13);
        }
    }

    if (create && truncate)
    {
        disposition = FILE_OVERWRITE_IF;
    }

    if ((LinuxFlags & LX_O_DIRECTORY) != 0)
    {
        options |= FILE_DIRECTORY_FILE;
    }

    ntPath.Buffer = ntPathBuffer;
    ntPath.Length = (USHORT)(pathLength * sizeof(WCHAR));
    ntPath.MaximumLength = (USHORT)((pathLength + 1) * sizeof(WCHAR));

    {
        ULONG k;

        for (k = 0; k < RTL_NUMBER_OF(g_LastNtPath) - 1 && ntPathBuffer[k] != 0; k++)
        {
            g_LastNtPath[k] = (CHAR)ntPathBuffer[k];
        }
        g_LastNtPath[k] = 0;
    }

    InitializeObjectAttributes(&attributes, &ntPath, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);

    for (slot = 3; slot < LX_MAX_FD; slot++)
    {
        if (!g_FdTable[slot].Used)
        {
            break;
        }
    }

    if (slot >= LX_MAX_FD)
    {
        g_LastOpenStatus = STATUS_TOO_MANY_OPENED_FILES;
        return (ULONG64)(-24);
    }

    g_FdTable[slot].Handle = NULL;
    status = ZwCreateFile(&g_FdTable[slot].Handle, access, &attributes, &statusBlock, NULL, FILE_ATTRIBUTE_NORMAL,
                          share, disposition, options, NULL, 0);
    g_OpenCount++;
    g_LastOpenStatus = (ULONG)status;

    if (!NT_SUCCESS(status))
    {
        g_FdTable[slot].Handle = NULL;
        g_FdTable[slot].Used = FALSE;
        g_LastOpenFd = 0xFFFFFFFFu;
        return LxNtStatusToErrno(status);
    }

    {
        FILE_STANDARD_INFORMATION standardInfo;
        NTSTATUS queryStatus = ZwQueryInformationFile(g_FdTable[slot].Handle, &statusBlock, &standardInfo,
                                                      sizeof(standardInfo), FileStandardInformation);
        g_FdTable[slot].IsDirectory = NT_SUCCESS(queryStatus) && standardInfo.Directory;
    }

    g_FdTable[slot].Used = TRUE;
    g_FdTable[slot].OpenFlags = LinuxFlags;
    g_FdTable[slot].Offset = 0;
    g_FdTable[slot].DirectoryCursor = 0;
    RtlZeroMemory(g_FdTable[slot].LinuxPath, sizeof(g_FdTable[slot].LinuxPath));
    {
        ULONG pathCopy = LxKernelPathLength(LinuxPath);

        if (pathCopy > sizeof(g_FdTable[slot].LinuxPath) - 1)
        {
            pathCopy = sizeof(g_FdTable[slot].LinuxPath) - 1;
        }
        RtlCopyMemory(g_FdTable[slot].LinuxPath, LinuxPath, pathCopy);
    }
    g_LastOpenFd = slot;

    return slot;
}

static ULONG64 LxReadFile(ULONG Fd, PVOID UserBuffer, ULONG Count)
{
    IO_STATUS_BLOCK statusBlock;
    NTSTATUS status;
    LARGE_INTEGER offset;

    g_BrkProbe[0] = (ULONG64)Fd;
    g_BrkProbe[1] = (ULONG64)(ULONG_PTR)UserBuffer;
    g_BrkProbe[2] = (ULONG64)Count;
    g_StatDebug[3] = (Fd < LX_MAX_FD && g_FdTable[Fd].Used) ? 1 : 0;
    g_BrkProbe[4] = (ULONG64)g_GetDentsCount;
    if (Fd >= LX_MAX_FD || !g_FdTable[Fd].Used || UserBuffer == NULL || Count == 0)
    {
        return (ULONG64)(-9);
    }

    offset.QuadPart = (LONGLONG)g_FdTable[Fd].Offset;

    status = ZwReadFile(g_FdTable[Fd].Handle, NULL, NULL, NULL, &statusBlock,
                        UserBuffer, Count, &offset, NULL);

    g_ReadCount++;
    g_LastReadStatus = (ULONG)status;

    if (status == STATUS_END_OF_FILE)
    {
        return 0;
    }

    if (!NT_SUCCESS(status))
    {
        return (ULONG64)(-(LONG)(status & 0xFFFF));
    }

    g_FdTable[Fd].Offset += statusBlock.Information;

    return statusBlock.Information;
}

static ULONG LxKernelPathLength(const char *LinuxPath)
{
    ULONG length = 0;

    while (length < 259 && LinuxPath[length] != 0)
    {
        length++;
    }

    return length;
}

static ULONG64 LxGetDents64(ULONG Fd, PVOID UserBuffer, ULONG Count)
{
    LX_FILE_BOTH_DIR_INFORMATION *info;
    IO_STATUS_BLOCK statusBlock;
    NTSTATUS status;
    ULONG bufferSize = 0x4000;
    PVOID buffer;
    ULONG written = 0;
    ULONG restart = 0;
    WCHAR ntPathBuffer[260];
    UNICODE_STRING directoryName;
    OBJECT_ATTRIBUTES attributes;
    HANDLE directoryHandle = NULL;
    ULONG pathLength;

    if (Fd >= LX_MAX_FD || !g_FdTable[Fd].Used || UserBuffer == NULL || Count == 0)
    {
        return (ULONG64)(-9);
    }
g_GetDentsCount++;

    if (g_ProbeMagicWritten == 0)
    {
        ULONG64 magic = 0x4C5852554E4B3031ull;
        ULONG64 readback = 0;
        LX_APC_STATE probeApc;
        BOOLEAN probeAttached = FALSE;

        g_ProbeMagicWritten = magic;
        g_ProbeMagicReadback = 0;
        g_ProbeMagicOk = 0;

        if (g_PicoProcessObject != NULL)
        {
            KeStackAttachProcess(g_PicoProcessObject, (PVOID)&probeApc);
            probeAttached = TRUE;
        }

        __try
        {
            RtlCopyMemory(UserBuffer, &magic, 8);
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            g_ProbeMagicOk = 0xEE;
        }

        __try
        {
            RtlCopyMemory(&readback, UserBuffer, 8);
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            readback = 0;
            g_ProbeMagicOk = 0xEF;
        }

        if (probeAttached)
        {
            KeUnstackDetachProcess((PVOID)&probeApc);
        }

        g_ProbeMagicReadback = readback;

        if (g_ProbeMagicOk == 0)
        {
            g_ProbeMagicOk = (readback == magic) ? 1 : 2;
        }
    }


    if (!g_FdTable[Fd].IsDirectory)
    {
        g_GetDentsStatus = 0xC0000103u;
        return (ULONG64)(-20);
    }

    pathLength = LxBuildNtPath(g_FdTable[Fd].LinuxPath, ntPathBuffer, RTL_NUMBER_OF(ntPathBuffer));
    if (pathLength == 0)
    {
        g_GetDentsStatus = 0xC0000037u;
        return (ULONG64)(-22);
    }

    directoryName.Buffer = ntPathBuffer;
    directoryName.Length = (USHORT)(pathLength * sizeof(WCHAR));
    directoryName.MaximumLength = (USHORT)((pathLength + 1) * sizeof(WCHAR));

    InitializeObjectAttributes(&attributes, &directoryName, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    g_LastDirectoryPath[0] = 0;
    {
        ULONG k;

        for (k = 0; k < RTL_NUMBER_OF(g_LastDirectoryPath) - 1 && ntPathBuffer[k] != 0; k++)
        {
            g_LastDirectoryPath[k] = (CHAR)ntPathBuffer[k];
        }
        g_LastDirectoryPath[k] = 0;
    }

    status = ZwCreateFile(&directoryHandle, FILE_LIST_DIRECTORY | SYNCHRONIZE, &attributes, &statusBlock, NULL,
                          FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN,
                          FILE_SYNCHRONOUS_IO_NONALERT | FILE_DIRECTORY_FILE, NULL, 0);
    g_GetDentsStatus = (ULONG)status;

    if (!NT_SUCCESS(status))
    {
        return LxNtStatusToErrno(status);
    }

    buffer = ExAllocatePoolWithTag(NonPagedPool, bufferSize, 'rDxL');
    if (buffer == NULL)
    {
        ZwClose(directoryHandle);
        g_GetDentsStatus = 0xC000009Au;
        return (ULONG64)(-12);
    }

    if (g_FdTable[Fd].DirectoryCursor != 0)
    {
        restart = 1;
    }

    status = ZwQueryDirectoryFile(directoryHandle, NULL, NULL, NULL, &statusBlock, buffer, bufferSize,
                                  FileBothDirectoryInformation, FALSE, NULL, restart);

    if (status == STATUS_NO_MORE_FILES || status == STATUS_END_OF_FILE)
    {
        status = STATUS_NO_MORE_FILES;
    }
    else if (NT_SUCCESS(status))
    {
        ULONG skip = 0;
        ULONG index = 0;

        info = (LX_FILE_BOTH_DIR_INFORMATION *)buffer;

        for (;;)
        {
            index++;

            if (index > g_FdTable[Fd].DirectoryCursor)
            {
                ULONG nameLength = info->FileNameLength / sizeof(WCHAR);
                ULONG recordLength;
                ULONG m;
                BOOLEAN isDirectory = (info->FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                LX_LINUX_DIRENT64 *entry = (LX_LINUX_DIRENT64 *)((PUCHAR)(ULONG_PTR)UserBuffer + written);

                recordLength = (ULONG)(19 + nameLength + 1);
                recordLength = (recordLength + 7) & ~7u;

                if (written + recordLength > Count || nameLength > 255)
                {
                    break;
                }
                {
                    LX_APC_STATE apcState;
                    BOOLEAN ok = FALSE;
                    BOOLEAN attached = FALSE;

                    if (g_PicoProcessObject != NULL)
                    {
                        KeStackAttachProcess(g_PicoProcessObject, (PVOID)&apcState);
                        attached = TRUE;
                    }

                    __try
                    {
                        entry->Inode = (ULONG64)((index + 1) * 2);
                        entry->Offset = written + recordLength;
                        entry->RecordLength = (USHORT)recordLength;
                        entry->Type = isDirectory ? 4 : 8;
                        for (m = 0; m < nameLength; m++)
                        {
                            entry->Name[m] = (CHAR)(UCHAR)info->FileName[m];
                        }

                        entry->Name[nameLength] = 0;
                        ok = TRUE;
                    }
                    __except (EXCEPTION_EXECUTE_HANDLER)
                    {
                        ok = FALSE;
                    }
                    if (attached)
                    {
                        KeUnstackDetachProcess((PVOID)&apcState);
                    }

                    if (written + recordLength <= sizeof(g_DirCache))
                    {
                        ULONG64 cacheIno = (ULONG64)((index + 1) * 2);
                        ULONG64 cacheOff = (ULONG64)(written + recordLength);
                        USHORT cacheReclen = (USHORT)recordLength;
                        UCHAR cacheType = isDirectory ? 4 : 8;

                        RtlZeroMemory(g_DirCache + written, recordLength);

                        __try
                        {
                            RtlCopyMemory(g_DirCache + written + 0, &cacheIno, 8);
                            RtlCopyMemory(g_DirCache + written + 8, &cacheOff, 8);
                            RtlCopyMemory(g_DirCache + written + 16, &cacheReclen, 2);
                            RtlCopyMemory(g_DirCache + written + 18, &cacheType, 1);
                        }
                        __except (EXCEPTION_EXECUTE_HANDLER)
                        {
                        }

                        for (m = 0; m < nameLength && (19 + m) < (LONG)recordLength; m++)
                        {
                            g_DirCache[written + 19 + m] = (CHAR)(UCHAR)info->FileName[m];
                        }

                        g_DirCacheLen = written + recordLength;
                    }

                    if (!ok)
                    {
                        ExFreePoolWithTag(buffer, 'rDxL');
                        ZwClose(directoryHandle);
                        g_GetDentsStatus = 0xC0000005u;
                        return (ULONG64)(-14);
                    }
                }

                written += recordLength;
            }

            if (info->NextEntryOffset == 0)
            {
                break;
            }

            info = (LX_FILE_BOTH_DIR_INFORMATION *)((PUCHAR)info + info->NextEntryOffset);
        }

        g_FdTable[Fd].DirectoryCursor = (ULONG64)index;
    }

    ExFreePoolWithTag(buffer, 'rDxL');
    ZwClose(directoryHandle);

    g_GetDentsStatus = (ULONG)status;
    g_GetDentsBytes = written;
    g_DirCacheUserAddr = (ULONG64)(ULONG_PTR)UserBuffer;

    if (written == 0 && !NT_SUCCESS(status))
    {
        return 0;
    }

    return written;
}

static ULONG64 LxCloseFile(ULONG Fd)
{
    if (Fd >= LX_MAX_FD || !g_FdTable[Fd].Used)
    {
        return (ULONG64)(-9);
    }

    ZwClose(g_FdTable[Fd].Handle);
    g_FdTable[Fd].Handle = NULL;
    g_FdTable[Fd].Used = FALSE;

    return 0;
}

typedef struct _LX_SYSCALL_REGISTERS
{
    ULONG64 Number;
    ULONG64 Args[6];
} LX_SYSCALL_REGISTERS;

static NTSTATUS LxDecodeSyscallRegisters(ULONG64 Context, LX_SYSCALL_REGISTERS *Registers)
{
    const UCHAR *frame = (const UCHAR *)(ULONG_PTR)Context;
    if (frame == NULL || Registers == NULL)
    {
        return STATUS_INVALID_PARAMETER;
    }
    __try
    {
        RtlCopyMemory(&Registers->Number, frame + 0x30, 8);
        RtlCopyMemory(&Registers->Args[0], frame + 0x148, 8);
        RtlCopyMemory(&Registers->Args[1], frame + 0x150, 8);
        RtlCopyMemory(&Registers->Args[2], frame + 0x40, 8);
        RtlCopyMemory(&Registers->Args[3], frame + 0x58, 8);
        RtlCopyMemory(&Registers->Args[4], frame + 0x48, 8);
        RtlCopyMemory(&Registers->Args[5], frame + 0x50, 8);
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        return GetExceptionCode();
    }
    return STATUS_SUCCESS;
}

static ULONG64 LxWritevCapture(ULONG64 Context)
{
    LX_SYSCALL_REGISTERS registers;
    LX_IOVEC *vectors;
    LX_APC_STATE apcState;
    BOOLEAN attached = FALSE;
    ULONG64 fd;
    ULONG64 iovAddress;
    ULONG64 count;
    ULONG64 sum = 0;
    ULONG64 total = 0;
    ULONG64 error = 0;
    ULONG64 ceiling = (ULONG64)(ULONG_PTR)MmHighestUserAddress;
    ULONG64 index;
    NTSTATUS status;
    UCHAR staging[512];

    status = LxDecodeSyscallRegisters(Context, &registers);
    g_WritevStatus = (ULONG)status;
    if (!NT_SUCCESS(status))
    {
        return (ULONG64)(-14);
    }
    fd = (ULONG)registers.Args[0];
    iovAddress = registers.Args[1];
    count = registers.Args[2];
    g_WritevFd = fd;
    g_WritevBase = iovAddress;
    g_WritevCnt = count;
    g_WritevIovBase = 0;
    g_WritevIovLen = 0;
    g_WritevParams0 = registers.Args[3];
    g_WritevParams1 = registers.Args[4];
    g_WritevParams2 = fd;
    g_WritevParams3 = iovAddress;
    g_WritevParams4 = count;
    g_WritevParams5 = registers.Args[3];
    g_WritevParams6 = registers.Args[4];
    g_WritevParams7 = registers.Args[5];
    if (fd != 1 && fd != 2 &&
        (fd >= LX_MAX_FD || !g_FdTable[fd].Used ||
         g_FdTable[fd].Handle == NULL ||
         (g_FdTable[fd].OpenFlags & LX_O_ACCMODE) == 0))
    {
        g_WritevStatus = STATUS_INVALID_HANDLE;
        return (ULONG64)(-9);
    }
    if (count > 1024)
    {
        g_WritevStatus = STATUS_INVALID_PARAMETER;
        return (ULONG64)(-22);
    }
    if (count == 0)
    {
        return 0;
    }
    if (iovAddress == 0 || iovAddress > ceiling ||
        count * sizeof(LX_IOVEC) - 1 > ceiling - iovAddress)
    {
        g_WritevStatus = STATUS_ACCESS_VIOLATION;
        return (ULONG64)(-14);
    }
    vectors = (LX_IOVEC *)ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                        (SIZE_T)count * sizeof(LX_IOVEC), 'vWxL');
    if (vectors == NULL)
    {
        g_WritevStatus = STATUS_INSUFFICIENT_RESOURCES;
        return (ULONG64)(-12);
    }
    __try
    {
        if (g_PicoProcessObject != NULL &&
            PsGetCurrentProcess() != g_PicoProcessObject)
        {
            KeStackAttachProcess(g_PicoProcessObject, &apcState);
            attached = TRUE;
        }
        __try
        {
            ProbeForRead((PVOID)(ULONG_PTR)iovAddress,
                         (SIZE_T)count * sizeof(LX_IOVEC), 1);
            RtlCopyMemory(vectors, (PVOID)(ULONG_PTR)iovAddress,
                          (SIZE_T)count * sizeof(LX_IOVEC));
            g_WritevIovBase = vectors[0].Base;
            g_WritevIovLen = vectors[0].Length;
            for (index = 0; index < count; index++)
            {
                if (vectors[index].Length > 0x7FFFFFFFFFFFFFFFull - sum)
                {
                    error = (ULONG64)(-22);
                    g_WritevStatus = STATUS_INVALID_PARAMETER;
                    break;
                }
                sum += vectors[index].Length;
            }
            for (index = 0; error == 0 && index < count && total < 0x7FFFF000ull; index++)
            {
                ULONG64 offset = 0;
                ULONG64 length = vectors[index].Length;
                ULONG64 base = vectors[index].Base;
                if (length == 0)
                {
                    continue;
                }
                if (length > 0x7FFFF000ull - total)
                {
                    length = 0x7FFFF000ull - total;
                }
                if (base == 0 || base > ceiling || length - 1 > ceiling - base)
                {
                    error = (ULONG64)(-14);
                    g_WritevStatus = STATUS_ACCESS_VIOLATION;
                    break;
                }
                while (offset < length)
                {
                    ULONG bytes = (ULONG)((length - offset > sizeof(staging)) ?
                                          sizeof(staging) : length - offset);
                    ULONG accepted = bytes;
                    ProbeForRead((PVOID)(ULONG_PTR)(base + offset), bytes, 1);
                    RtlCopyMemory(staging, (PVOID)(ULONG_PTR)(base + offset), bytes);
                    if (fd == 1 || fd == 2)
                    {
                        ULONG capacity = (ULONG)sizeof(g_WriteBuffer) - 1;
                        ULONG copied = g_WriteLength < capacity ? capacity - g_WriteLength : 0;
                        if (copied > bytes)
                        {
                            copied = bytes;
                        }
                        if (copied != 0)
                        {
                            RtlCopyMemory(g_WriteBuffer + g_WriteLength, staging, copied);
                            g_WriteLength += copied;
                            g_WriteBuffer[g_WriteLength] = 0;
                        }
                    }
                    else
                    {
                        IO_STATUS_BLOCK io;
                        LARGE_INTEGER fileOffset;
                        fileOffset.QuadPart = (LONGLONG)g_FdTable[fd].Offset;
                        RtlZeroMemory(&io, sizeof(io));
                        status = ZwWriteFile(g_FdTable[fd].Handle, NULL, NULL, NULL,
                                             &io, staging, bytes, &fileOffset, NULL);
                        if (!NT_SUCCESS(status))
                        {
                            g_WritevStatus = (ULONG)status;
                            error = LxNtStatusToErrno(status);
                            break;
                        }
                        accepted = (ULONG)io.Information;
                        g_FdTable[fd].Offset += accepted;
                    }
                    total += accepted;
                    offset += accepted;
                    if (accepted != bytes)
                    {
                        error = total != 0 ? 0 : (ULONG64)(-5);
                        goto vectorDone;
                    }
                }
            }
vectorDone:
            if (error == 0)
            {
                g_WritevStatus = STATUS_SUCCESS;
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            g_WritevStatus = (ULONG)GetExceptionCode();
            error = (ULONG64)(-14);
        }
    }
    __finally
    {
        if (attached)
        {
            KeUnstackDetachProcess(&apcState);
        }
        ExFreePoolWithTag(vectors, 'vWxL');
    }
    g_WriteFd = (ULONG)fd;
    g_WriteStatus = (ULONG)g_WritevStatus;
    if (total != 0)
    {
        g_WriteCount++;
    }
    return total != 0 ? total : error;
}

#include "lxio_runtime.h"
#include "lxmap_runtime.h"

static ULONG64 LxHandleSyscall(ULONG64 Number, ULONG64 *Parameters, ULONG64 Context)
{
    LX_SYSCALL_REGISTERS regs;
    ULONG64 localArgs[7];
    ULONG indexArg;
    ULONG64 arg0;
    ULONG64 arg1;
    ULONG64 arg2;
    if (NT_SUCCESS(LxDecodeSyscallRegisters(Context, &regs)))
    {
        localArgs[0] = 0;
        for (indexArg = 0; indexArg < 6; indexArg++)
        {
            localArgs[indexArg + 1] = regs.Args[indexArg];
        }
    }
    else
    {
        for (indexArg = 0; indexArg < 7; indexArg++)
        {
            localArgs[indexArg] = Parameters[indexArg];
        }
    }
    Parameters = localArgs;
    arg0 = Parameters[0];
    arg1 = Parameters[1];
    arg2 = Parameters[2];
    if (g_TlsBlockBase != 0 && g_SetDescriptorBaseFn != 0)
    {
        __try
        {
            PETHREAD tlsThread = PsGetCurrentThread();
            ULONG64 tlsUserBase = g_TlsBlockBase - 0x2000;

            ((ULONG64(*)(ULONG, ULONG64))g_SetDescriptorBaseFn)(0, g_TlsBlockBase);
            RtlCopyMemory((UCHAR *)tlsThread + 0xF0, &tlsUserBase, sizeof(tlsUserBase));
            g_FsSyscallRefreshes++;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            g_FsSyscallRefreshFault = 1;
        }
    }

    g_TraceRing[g_TraceIdx & 63] = Number;
    g_TraceRing[(g_TraceIdx + 1) & 63] = arg0;
    g_TraceRing[(g_TraceIdx + 2) & 63] = arg1;
    g_TraceIdx += 3;
    g_TraceTotal++;
    if (g_EntryCount < 8)
    {
        g_EntryDump[g_EntryCount][0] = Number;
        g_EntryDump[g_EntryCount][1] = arg0;
        g_EntryDump[g_EntryCount][2] = arg1;
        g_EntryDump[g_EntryCount][3] = arg2;
        g_EntryCount++;
    }

    switch (Number)
    {
    case LX_SYS_OPEN:
        return LxSysOpenDecoded(Context, FALSE);
    case LX_SYS_OPENAT:
        return LxSysOpenDecoded(Context, TRUE);
    case LX_SYS_STAT:
    case LX_SYS_LSTAT:
    case LX_SYS_FSTAT:
    case LX_SYS_NEWFSTATAT:
        return LxSysStatDecoded(Context, (ULONG)Number);
    case LX_SYS_READ:
        return LxSysReadDecoded(Context, FALSE);
    case LX_SYS_PREAD64:
        return LxSysReadDecoded(Context, TRUE);
    case LX_SYS_EXIT:
    case LX_SYS_EXIT_GROUP:
    {
        LX_SYSCALL_REGISTERS registers;
        NTSTATUS status = LxDecodeSyscallRegisters(Context, &registers);
        if (!NT_SUCCESS(status))
        {
            return (ULONG64)(-14);
        }
        g_ExitCode = (ULONG)registers.Args[0];
        g_ExitCalled = 1;
        g_ExitThreadPtr = (ULONG64)(ULONG_PTR)PsGetCurrentThread();
        g_ExitTermStatus = STATUS_SUCCESS;
        g_ExitSuspended = 0;
        if (g_SuspendThreadFn != 0 && g_PicoThreadObject != 0)
        {
            ULONG prevSuspend = 0;
            __try
            {
                ((NTSTATUS (*)(PVOID, PULONG))g_SuspendThreadFn)(g_PicoThreadObject, &prevSuspend);
                g_ExitSuspended = 1;
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                g_ExitSuspended = 0xDEAD;
            }
        }
        return 0;
    }
    case LX_SYS_CLOSE:
        return LxCloseFile((ULONG)Parameters[1]);

    case LX_SYS_GETDENTS64:
    {
        ULONG fd = (ULONG)Parameters[1];
        ULONG64 gdBuf = Parameters[2];
        ULONG count = (ULONG)Parameters[3];
        {
            ULONG64 tfRsi = 0;
            ULONG64 tfRdx = 0;
            ULONG64 tfR10 = 0;
            __try
            {
                tfRsi = Parameters[2];
                tfRdx = Parameters[3];
                tfR10 = Parameters[4];
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                tfRsi = 0;
                tfRdx = 0;
                tfR10 = 0;
            }
            g_StatDebug[5] = tfRsi;
            g_StatDebug[6] = tfRdx;
            if (tfRdx > 0x1000)
            {
                gdBuf = tfRdx;
            }
            if (tfR10 > 0 && tfR10 <= 0x100000)
            {
                count = (ULONG)tfR10;
            }
            if (Parameters[1] != 0 && Parameters[1] < 0x1000)
            {
                fd = (ULONG)Parameters[1];
            }
        }
        if (count == 0 || count > 0x4000)
        {
            count = (count == 0) ? 1024 : 0x4000;
        }
        g_StatDebug[7] = gdBuf;
        return LxGetDents64(fd, (PVOID)(ULONG_PTR)gdBuf, count);
    }

    case LX_SYS_ACCESS:
    {
        CHAR accessPath[260];
        WCHAR accessNt[300];
        ULONG accessLength;
        NTSTATUS accessStatus;

        accessLength = LxCopyLinuxPath(Parameters[1], accessPath, sizeof(accessPath));

        if (accessLength == 0)
        {
            return (ULONG64)(-14);
        }

        if (LxBuildNtPath(accessPath, accessNt, RTL_NUMBER_OF(accessNt)) == 0)
        {
            return (ULONG64)(-2);
        }

        accessStatus = LxQueryExists(accessNt);

        if (!NT_SUCCESS(accessStatus))
        {
            return (ULONG64)(-2);
        }

        return 0;
    }

    case LX_SYS_LSEEK:
    {
        ULONG64 fd = Parameters[1];
        LONG64 offset = (LONG64)Parameters[2];
        ULONG64 whence = Parameters[3];
        ULONG64 base;
        LONGLONG newPosition;

        if (fd >= LX_MAX_FD || !g_FdTable[fd].Used)
        {
            return (ULONG64)(-9);
        }

        base = g_FdTable[fd].Offset;

        if (whence == 0)
        {
            newPosition = offset;
        }
        else if (whence == 1)
        {
            newPosition = (LONGLONG)base + offset;
        }
        else if (whence == 2)
        {
            FILE_STANDARD_INFORMATION sizeInfo;
            IO_STATUS_BLOCK seekStatusBlock;

            if (!NT_SUCCESS(ZwQueryInformationFile(g_FdTable[fd].Handle, &seekStatusBlock, &sizeInfo,
                                                  sizeof(sizeInfo), FileStandardInformation)))
            {
                return (ULONG64)(-5);
            }

            newPosition = sizeInfo.EndOfFile.QuadPart + offset;
        }
        else
        {
            return (ULONG64)(-22);
        }

        if (newPosition < 0)
        {
            return (ULONG64)(-22);
        }

        g_FdTable[fd].Offset = (ULONG64)newPosition;

        g_SeekCount++;
        g_LastSeekResult = (ULONG64)newPosition;

        return (ULONG64)newPosition;
    }

    case LX_SYS_IOCTL:
        return 0;

    case LX_SYS_WRITE:
    {
        ULONG64 values[6];
        ULONG64 fd = 0;
        ULONG64 buffer = 0;
        ULONG64 length = 0;
        ULONG i;
        BOOLEAN haveBuffer = FALSE;
        BOOLEAN haveFd = FALSE;

        for (i = 0; i < 6; i++)
        {
            values[i] = regs.Args[i];
        }

        for (i = 0; i < 6; i++)
        {
            if (!haveFd && (values[i] == 1 || values[i] == 2))
            {
                fd = values[i];
                haveFd = TRUE;
            }
        }

        buffer = values[2];
        haveBuffer = TRUE;

        __try
        {
            ULONG64 writeCount = 0;

            writeCount = Parameters[3];

            g_WriteDebug[7] = writeCount;

            length = writeCount;

            if (length == 0 || length > 0x100000)
            {
                length = 4096;
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            length = 4096;
        }

        g_WriteDebug[0] = values[0];
        g_WriteDebug[1] = values[1];
        g_WriteDebug[2] = values[2];
        g_WriteDebug[3] = buffer;
        g_WriteDebug[4] = fd;
        g_WriteDebug[5] = values[3];
        g_WriteDebug[6] = length;

        if (g_WriteContextDone == 0)
        {
            g_WriteContextDone = 1;

            for (i = 0; i < 64; i++)
            {
                ULONG64 value = 0;
                PUCHAR slot = (PUCHAR)(ULONG_PTR)Context + i * 8;

                __try
                {
                    RtlCopyMemory(&value, slot, 8);
                }
                __except (EXCEPTION_EXECUTE_HANDLER)
                {
                    value = 0xDEADBEEFDEADBEEFull;
                }

                g_WriteContext[i] = value;
            }
        }

{
            ULONG64 contextCount = 0;

            __try
            {
                contextCount = Parameters[3];
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                contextCount = 0;
            }

            UNREFERENCED_PARAMETER(contextCount);
        }

        if (haveBuffer && length == 0)
        {
            if (g_GetContextFn != 0)
            {
                UCHAR contextBuffer[0x200];
                NTSTATUS contextStatus;

                RtlZeroMemory(contextBuffer, sizeof(contextBuffer));

                contextStatus = ((NTSTATUS (*)(PVOID, PVOID, ULONG))g_GetContextFn)(
                    KeGetCurrentThread(), contextBuffer, 0x10000Bu);

                g_GetContextStatus = (ULONG)contextStatus;

                if (NT_SUCCESS(contextStatus))
                {
                    g_ContextRdx = *(ULONG64 *)(contextBuffer + 0x88);

                    if (g_ContextRdx > 0 && g_ContextRdx < 0x10000)
                    {
                        length = (ULONG)g_ContextRdx;
                    }
                }
            }

            if (length == 0)
            {
                length = 8;
            }
        }

        if (haveBuffer && length > 0)
        {
            if (length > sizeof(g_WriteBuffer) - 1)
            {
                length = sizeof(g_WriteBuffer) - 1;
            }

            if (g_WriteCount < 64)
            {
                if (g_WriteCount == 0)
                {
                    RtlZeroMemory(g_WriteBuffer, sizeof(g_WriteBuffer));
                    g_WriteLength = 0;
                }

                {
                    ULONG appendAt = g_WriteLength;
                    BOOLEAN stored = FALSE;

                    if (appendAt + length >= sizeof(g_WriteBuffer) - 1)
                    {
                        appendAt = 0;
                    }

                    do
                    {
                        if (length > 0 && length <= 256 && g_PicoProcessObject != NULL)
                        {
                            CHAR staging[256];
                            LX_APC_STATE pullApc;
                            BOOLEAN pulled = FALSE;

                            KeStackAttachProcess(g_PicoProcessObject, (PVOID)&pullApc);

                            __try
                            {
                                ProbeForRead((PVOID)(ULONG_PTR)buffer, length, 1);
                                RtlCopyMemory(staging, (PVOID)(ULONG_PTR)buffer, length);
                                pulled = TRUE;
                            }
                            __except (EXCEPTION_EXECUTE_HANDLER)
                            {
                                pulled = FALSE;
                            }

                            KeUnstackDetachProcess((PVOID)&pullApc);

                            if (pulled)
                            {
                                ULONG pi;
                                ULONG nonZero = 0;

                                for (pi = 0; pi < length; pi++)
                                {
                                    if ((UCHAR)staging[pi] != 0)
                                    {
                                        nonZero++;
                                    }
                                }

                                if (nonZero > 0)
                                {
                                    RtlCopyMemory(g_WriteBuffer + appendAt, staging, length);
                                    appendAt += length;
                                    g_WriteBuffer[appendAt] = 0;
                                    g_WriteLength = appendAt;
                                    g_WriteCount++;
                                    g_WriteFd = (ULONG)fd;
                                    g_WriteStatus = 0xC0000002u;
                                    stored = TRUE;
                                    if (g_WriteCount == 2 && length >= 8)
                                    {
                                        ULONG64 fsVal = 0;
                                        ULONG64 marker = 0;

                                        RtlCopyMemory(&marker, staging, sizeof(marker));
                                        RtlCopyMemory(&fsVal, staging + 8, sizeof(fsVal));
                                        g_FsUserMarker = marker;
                                        g_FsUserValue = fsVal;
                                    }
                                    if (g_SetDescriptorBaseFn != 0 && g_TlsBlockBase != 0 &&
                                        g_FsAutoSetDone == 0)
                                    {
                                        __try
                                        {
                                            PETHREAD fsThread = PsGetCurrentThread();
                                            ULONG64 fsValue = g_TlsBlockBase;
                                            ULONG64 userFsBase = 0;

                                            ((ULONG64(*)(ULONG, ULONG64))g_SetDescriptorBaseFn)(0, g_TlsBlockBase);
                                            userFsBase = g_TlsBlockBase - 0x2000;
                                            RtlCopyMemory((UCHAR *)fsThread + 0xF0, &userFsBase, sizeof(userFsBase));
                                            g_FsAutoSetDone = 1;
                                            g_FsBaseAutoSet = __readmsr(0xC0000100);
                                        }
                                        __except (EXCEPTION_EXECUTE_HANDLER)
                                        {
                                            g_FsAutoSetDone = 0xFF;
                                        }
                                    }
                                    break;
                                }
                            }
                        }

                        if (g_DirCacheUserAddr != 0 && g_DirCacheLen != 0 &&
                            (ULONG64)(ULONG_PTR)buffer >= g_DirCacheUserAddr &&
                            (ULONG64)(ULONG_PTR)buffer < g_DirCacheUserAddr + g_DirCacheLen)
                        {
                            ULONG offset = (ULONG)((ULONG64)(ULONG_PTR)buffer - g_DirCacheUserAddr);
                            ULONG take = length;

                            if (offset + take > g_DirCacheLen)
                            {
                                take = (ULONG)(g_DirCacheLen - offset);
                            }

                            RtlCopyMemory(g_WriteBuffer + appendAt, g_DirCache + offset, take);
                            appendAt += take;
                            g_WriteBuffer[appendAt] = 0;
                            g_WriteLength = appendAt;
                            g_WriteCount++;
                            g_WriteFd = (ULONG)fd;
                            g_WriteStatus = 0xC0000001u;
                            stored = TRUE;
                            break;
                        }

                        RtlCopyMemory(g_WriteBuffer + appendAt, (PVOID)(ULONG_PTR)buffer, length);
                        appendAt += length;
                        g_WriteBuffer[appendAt] = 0;
                        g_WriteLength = appendAt;
                        g_WriteCount++;
                        g_WriteFd = (ULONG)fd;
                        g_WriteStatus = 0;
                        stored = TRUE;
                    } while (0);

                    UNREFERENCED_PARAMETER(stored);
                }
            }
        }

        return (ULONG64)length;
    }

    case LX_SYS_BRK:
        {
            ULONG64 brkTarget = arg1;

            if (brkTarget == 0 && arg0 != 0)
            {
                brkTarget = arg0;
            }

            g_BrkProbe[7] = 0xBBBB0001ull;
            g_BrkDebug[0] = arg0;
            g_BrkDebug[1] = arg1;
            g_BrkDebug[2] = Parameters[2];
            g_BrkDebug[3] = Context;
            g_BrkDebug[4] = brkTarget;
            g_BrkDebug[5] = 0;
            g_BrkDumpCount++;

            if (g_BrkRegionBase == 0 && g_LastPicoHandle != 0)
            {
                PVOID regionBase = (PVOID)(ULONG_PTR)0x50000000ull;
                SIZE_T regionSize = (SIZE_T)0x2000000ull;
                NTSTATUS regionStatus;
                g_StatDebug[0] = (ULONG64)(ULONG_PTR)g_LastPicoHandle;
                g_StatDebug[1] = (ULONG64)(ULONG_PTR)regionBase;
                g_StatDebug[2] = (ULONG64)regionSize;
                regionStatus = ZwAllocateVirtualMemory((HANDLE)g_LastPicoHandle, &regionBase, 0, &regionSize,
                                                       MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                g_BrkProbe[3] = (ULONG64)(ULONG_PTR)regionBase;
                g_StatDebug[4] = (ULONG64)regionSize;
                g_BrkRegionStatus = (ULONG64)regionStatus;
                if (NT_SUCCESS(regionStatus))
                {
                    g_BrkRegionBase = (ULONG64)(ULONG_PTR)regionBase;
                    g_BrkRegionSize = (ULONG64)regionSize;
                    g_BrkCurrent = g_BrkRegionBase;
                }
            }
            if (g_BrkRegionBase != 0 && brkTarget != 0 && brkTarget >= g_BrkRegionBase &&
                brkTarget <= g_BrkRegionBase + g_BrkRegionSize)
            {
                g_BrkCurrent = brkTarget;
                g_BrkOk++;
                return brkTarget;
            }
            if (brkTarget == 0)
            {
                return g_BrkCurrent;
            }

            if (g_ElfBase != 0 && brkTarget >= g_ElfBase && brkTarget <= g_ElfBase + g_ElfViewSize)
            {
                g_BrkCurrent = brkTarget;
                g_BrkOk++;
                return brkTarget;
            }
            if (brkTarget >= g_PoolBase && brkTarget <= g_PoolBase + g_PoolSize)
            {
                if (brkTarget > g_BrkCurrent && g_LastPicoHandle != 0)
                {
                    ULONG64 needBase = g_BrkCurrent & ~0xFFFull;
                    ULONG64 needSize = ((brkTarget - needBase) + 0xFFFull) & ~0xFFFull;
                    PVOID commitBase = (PVOID)(ULONG_PTR)needBase;
                    SIZE_T commitSize = (SIZE_T)needSize;
                    NTSTATUS commitStatus;
                    commitStatus = ZwAllocateVirtualMemory((HANDLE)g_LastPicoHandle, &commitBase, 0, &commitSize,
                                                           MEM_COMMIT, PAGE_READWRITE);
                    g_BrkCommitStatus = (ULONG64)commitStatus;
                    g_BrkCommitBase = (ULONG64)(ULONG_PTR)commitBase;
                    g_BrkCommitSize = (ULONG64)commitSize;
                }
                g_BrkCurrent = brkTarget;
                g_BrkOk++;
                return brkTarget;
            }

            g_BrkReject++;
            if (g_BrkLastBad == 0)
            {
                g_BrkLastBad = brkTarget;
            }
            return g_BrkCurrent;
        }

    case LX_SYS_MMAP:
    {
        ULONG64 mapAddress = 0;
        ULONG64 mapLength = 0;
        ULONG64 mapProt = 0;
        ULONG64 mapFlags = 0;
        ULONG64 mapFd = 0;
        ULONG64 mapOffset = 0;
        ULONG desiredProtection;
        LX_SYSCALL_REGISTERS registers;
        if (!NT_SUCCESS(LxDecodeSyscallRegisters(Context, &registers)))
        {
            return (ULONG64)(-14);
        }
        mapAddress = registers.Args[0];
        mapLength = registers.Args[1];
        mapProt = registers.Args[2];
        mapFlags = registers.Args[3];
        mapFd = (ULONG)registers.Args[4];
        mapOffset = registers.Args[5];
        if ((mapFlags & 0x20u) == 0)
        {
            ULONG64 fileMapResult = LxSysMmapFile(Context);
            if (g_FileMapTraceCount != 0 && g_FileMapTraceCount <= 4)
            {
                g_FileMapTrace[(g_FileMapTraceCount - 1) * 7 + 6] = fileMapResult;
            }
            return fileMapResult;
        }
        if (mapLength == 0 || mapLength > 0x40000000ull || (mapOffset & 0xFFF) != 0)
        {
            return (ULONG64)(-22);
        }
        if ((mapFlags & 0x20u) != 0)
        {
            mapFd = (ULONG64)(-1);
        }
        else if (mapFd >= LX_MAX_FD || !g_FdTable[mapFd].Used)
        {
            return (ULONG64)(-9);
        }

        g_MmapDebug[0] = mapAddress;
        g_MmapDebug[1] = mapLength;
        g_MmapDebug[2] = mapProt;
        g_MmapDebug[3] = mapFlags;
        g_MmapDebug[4] = mapFd;
        g_MmapDebug[5] = mapOffset;
        g_MmapDebug[6] = (mapFd < LX_MAX_FD && g_FdTable[mapFd].Used) ? 1 : 0;
        g_MmapDebug[7] = (mapFd < LX_MAX_FD) ? (ULONG64)(ULONG_PTR)g_FdTable[mapFd].Handle : 0;

        mapLength = (mapLength + 0xFFF) & ~0xFFFull;

        if (mapProt & 0x4u)
        {
            desiredProtection = PAGE_EXECUTE_READWRITE;
        }
        else if (mapProt & 0x2u)
        {
            desiredProtection = PAGE_READWRITE;
        }
        else
        {
            desiredProtection = PAGE_READONLY;
        }

        if ((mapFlags & 0x10u) == 0)
        {
            mapAddress = mapAddress & ~0xFFFull;
        }

        if (mapAddress == 0 && (mapFlags & 0x20u) == 0)
        {
            mapAddress = g_MmapCurrent;
        }
        if (mapAddress != 0 && g_PoolSize != 0 && mapAddress + mapLength > g_PoolBase + g_PoolSize)
        {
            if ((mapFlags & 0x20u) == 0)
            {
                return (ULONG64)(-12);
            }
            mapAddress = 0;
        }

        if (mapFd < LX_MAX_FD && g_FdTable[mapFd].Used && g_FdTable[mapFd].Handle != NULL &&
            g_PicoProcessObject != NULL)
        {
            HANDLE sectionHandle = NULL;
            OBJECT_ATTRIBUTES sectionAttributes;
            PVOID viewBase = (PVOID)(ULONG_PTR)mapAddress;
            SIZE_T viewSize = 0;
            LARGE_INTEGER sectionOffset;
            LARGE_INTEGER fileSize;
            IO_STATUS_BLOCK sectionIosb;
            FILE_STANDARD_INFORMATION fileInfo;
            NTSTATUS mapStatus;

            __try
            {
                RtlZeroMemory(&fileInfo, sizeof(fileInfo));
                mapStatus = ZwQueryInformationFile(g_FdTable[mapFd].Handle, &sectionIosb, &fileInfo,
                                                   sizeof(fileInfo), FileStandardInformation);

                g_MmapDebug[6] = (ULONG64)mapStatus;

                if (NT_SUCCESS(mapStatus))
                {
                    fileSize.QuadPart = fileInfo.EndOfFile.QuadPart;
                    g_MmapDebug[7] = (ULONG64)fileSize.QuadPart;
                }
                else
                {
                    fileSize.QuadPart = (LONGLONG)(mapOffset + mapLength);
                }
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                fileSize.QuadPart = (LONGLONG)(mapOffset + mapLength);
            }

            sectionOffset.QuadPart = (LONGLONG)mapOffset;
            InitializeObjectAttributes(&sectionAttributes, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);

            mapStatus = ZwCreateSection(&sectionHandle, SECTION_MAP_READ, &sectionAttributes, &fileSize,
                                        PAGE_READONLY, SEC_COMMIT, g_FdTable[mapFd].Handle);

            g_LastMmapStatus = (ULONG64)mapStatus | 0x100000000ull;
            g_MmapDebug[6] = (ULONG64)mapStatus;
            g_MmapDebug[7] = fileSize.QuadPart;

            if (NT_SUCCESS(mapStatus))
            {
                mapStatus = ZwMapViewOfSection(sectionHandle, (HANDLE)g_LastPicoHandle, &viewBase, 0, 0,
                                               &sectionOffset, &viewSize, ViewUnmap, 0, PAGE_READONLY);

                ZwClose(sectionHandle);

                g_LastMmapStatus = (ULONG64)mapStatus | 0x200000000ull;

                if (NT_SUCCESS(mapStatus))
                {
                    g_MmapCurrent = (ULONG64)(ULONG_PTR)viewBase + viewSize;
                    g_MmapCount++;
                    g_LastMmapAddress = (ULONG64)(ULONG_PTR)viewBase;
                    g_LastMmapStatus = 0;

                    {
                        UCHAR probeBytes[16];
                        ULONG probeIndex;

                        RtlZeroMemory(probeBytes, sizeof(probeBytes));

                        __try
                        {
                            RtlCopyMemory(probeBytes, viewBase, 16);
                        }
                        __except (EXCEPTION_EXECUTE_HANDLER)
                        {
                            probeBytes[0] = 0xEE;
                        }

                        for (probeIndex = 0; probeIndex < 16; probeIndex++)
                        {
                            g_MmapBytes[probeIndex] = probeBytes[probeIndex];
                        }
                    }

                    return g_LastMmapAddress;
                }
            }
        }

        if (g_PicoProcessObject != NULL && g_LastPicoHandle != NULL && (mapFlags & 0x20u) != 0 && mapFd > LX_MAX_FD)
        {
            ULONG64 allocBase = 0;
            ULONG64 allocSize = (mapLength + 0xFFFFull) & ~0xFFFFull;
            NTSTATUS allocStatus;
            ULONG allocProt = PAGE_READWRITE;
            if (mapProt & 0x4u)
            {
                allocProt = PAGE_EXECUTE_READWRITE;
            }
            allocBase = 0;
            /* 按 lxcore 的 LxpMmAllocateMapVm 语义：一次 MEM_COMMIT|MEM_RESERVE，
               不再分步 RESERVE+逐块 COMMIT（那会丢 PTE） */
            if (g_PicoProcessObject != NULL)
            {
                HANDLE picoProcHandle = NULL;
                if (NT_SUCCESS(ObOpenObjectByPointer(g_PicoProcessObject, 0, NULL, 0x1F0000, NULL, KernelMode, &picoProcHandle)))
                {
                    g_LastPicoHandle = (ULONG64)picoProcHandle;
                    g_MmapDebug[9] = 0xA1u;
                }
            }
            allocStatus = ZwAllocateVirtualMemory((HANDLE)g_LastPicoHandle, (PVOID *)(ULONG_PTR)&allocBase, 0,
                                                  (PSIZE_T)&allocSize, MEM_COMMIT | MEM_RESERVE, allocProt);
            if (NT_SUCCESS(allocStatus))
            {
                ULONG64 cAddr = allocBase;
                ULONG64 cRemain = allocSize;
                while (cRemain > 0)
                {
                    ULONG64 cSize = (cRemain > 0x10000ull) ? 0x10000ull : cRemain;
                    PVOID cBase = (PVOID)(ULONG_PTR)cAddr;
                    SIZE_T cLen = (SIZE_T)cSize;
                    NTSTATUS cStatus = ZwAllocateVirtualMemory((HANDLE)g_LastPicoHandle, &cBase, 0, &cLen,
                                                               MEM_COMMIT, allocProt);
                    if (!NT_SUCCESS(cStatus))
                    {
                        g_MmapDebug[6] = (ULONG64)cStatus;
                        break;
                    }
                    cAddr += cSize;
                    cRemain -= cSize;
                }
            }
            g_MmapDebug[6] = (ULONG64)allocStatus;
            g_MmapDebug[7] = allocBase;
            g_MmapRaw[1] = (ULONG64)g_MmapTouchPages;
            if (NT_SUCCESS(allocStatus))
            {
                {
                    ULONG64 tp = allocBase;
                    ULONG64 tend = allocBase + allocSize;
                    ULONG tpages = 0;
                    __try
                    {
                        while (tp < tend && tpages < 128)
                        {
                            *(volatile UCHAR *)(ULONG_PTR)tp = 0;
                            tp += 4096;
                            tpages++;
                        }
                    }
                    __except (EXCEPTION_EXECUTE_HANDLER)
                    {
                    }
                    g_MmapTouchPages = tpages;
                g_MmapDebug[0] = (ULONG64)tpages;
                }
                g_MmapCurrent = allocBase + allocSize;
                g_MmapCount++;
                g_LastMmapAddress = allocBase;
                g_LastMmapStatus = 0;
                return allocBase;
            }
        }
        if (g_PicoProcessObject != NULL && g_LastPicoHandle != NULL)
        {
            HANDLE anonSection = NULL;
            OBJECT_ATTRIBUTES anonAttr;
            PVOID anonBase = NULL;
            if ((mapFlags & 0x10u) != 0 && mapAddress != 0)
            {
                anonBase = (PVOID)(ULONG_PTR)mapAddress;
            }
            SIZE_T anonViewSize = 0;
            LARGE_INTEGER anonSize;
            NTSTATUS anonStatus;
            ULONG anonProt = PAGE_READWRITE;
            if (mapProt & 0x4u)
            {
                anonProt = PAGE_EXECUTE_READWRITE;
            }
            else if (mapProt & 0x2u)
            {
                anonProt = PAGE_READWRITE;
            }
            else
            {
                anonProt = PAGE_READONLY;
            }
            anonSize.QuadPart = (LONGLONG)mapLength;
            InitializeObjectAttributes(&anonAttr, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            anonStatus = ZwCreateSection(&anonSection, SECTION_MAP_READ | SECTION_MAP_WRITE,
                                         &anonAttr, &anonSize, PAGE_READWRITE, SEC_COMMIT, NULL);
            g_LastMmapStatus = (ULONG64)anonStatus | 0x300000000ull;
            if (NT_SUCCESS(anonStatus))
            {
                anonStatus = ZwMapViewOfSection(anonSection, (HANDLE)g_LastPicoHandle, &anonBase, 0, 0, NULL,
                                                &anonViewSize, ViewUnmap, 0, anonProt);
                ZwClose(anonSection);
                g_LastMmapStatus = (ULONG64)anonStatus | 0x400000000ull;
                if (NT_SUCCESS(anonStatus))
                {
                    g_MmapCurrent = (ULONG64)(ULONG_PTR)anonBase + anonViewSize;
                    g_MmapCount++;
                    g_LastMmapAddress = (ULONG64)(ULONG_PTR)anonBase;
                    g_LastMmapStatus = 0;
                    g_MmapDebug[6] = (ULONG64)(ULONG_PTR)anonBase;
                    g_MmapDebug[7] = (ULONG64)anonViewSize;
                    return g_LastMmapAddress;
                }
            }
        }
        g_MmapCurrent = mapAddress + mapLength;
        g_MmapCount++;
        g_LastMmapAddress = mapAddress;
        g_LastMmapStatus = 0xC0000004u;
        return mapAddress;
    }

    case LX_SYS_ARCH_PRCTL:
    {
        ULONG64 code = arg0;
        ULONG64 address = arg1;
        g_ArchArg0 = arg0;
        g_ArchArg1 = arg1;
        if (code != 0x1001 && code != 0x1002 && code != 0x1003)
        {
            code = arg1;
            address = arg2;
        }
        if (code != 0x1001 && code != 0x1002 && code != 0x1003)
        {
            ULONG64 *shifted = Parameters + 1;
            if (shifted[0] == 0x1001 || shifted[0] == 0x1002 || shifted[0] == 0x1003)
            {
                code = shifted[0];
                address = shifted[2];
            }
        }
        if (code == 0x1002)
        {
            if (g_TlsRegMode == 0)
            {
                if (g_TlsSetupDone != 0 && g_TlsBlockBase != 0)
                {
                    address = g_TlsBlockBase;
                    g_FsAddrRedirected = 1;
                }
            }
            else if (address != 0)
            {
                g_TlsBlockBase = address;
                g_FsAddrRedirected = 0;
            }
            g_FsSetAttempt++;
            g_FsSetAddr = address;
            {
                LX_APC_STATE archApc;

                KeStackAttachProcess(g_PicoProcessObject, (PVOID)&archApc);
                {
                    PETHREAD selfThread = PsGetCurrentThread();
                    ULONG64 fsValue = address;

                    RtlCopyMemory((UCHAR *)selfThread + 0x678, &fsValue, sizeof(fsValue));
                    ((ULONG64(*)(ULONG, ULONG64))g_SetDescriptorBaseFn)(0, address);
                    g_FsSelfImplemented = 1;
                }
                KeUnstackDetachProcess((PVOID)&archApc);
            }
            g_FsSetCalled = 1;
            g_FsBaseAfterSet = __readmsr(0xC0000100);
            g_FsSetOk = (g_FsBaseAfterSet == address) ? 1 : 0;
            g_ArchPrctlCalls++;
            return 0;
        }
        return 0;
    }
    case LX_SYS_SET_TID_ADDRESS:
        return 1;

    case LX_SYS_UNAME:
    {
        LX_LINUX_UTSNAME uts;
        ULONG64 utsTarget = Parameters[1];

        if (utsTarget == 0)
        {
            utsTarget = Parameters[2];
        }

        if (utsTarget == 0)
        {
            return (ULONG64)(-14);
        }

        RtlZeroMemory(&uts, sizeof(uts));
        RtlCopyMemory(uts.SysName, (const VOID *)"Linux", 5);
        RtlCopyMemory(uts.NodeName, (const VOID *)"lxrun", 5);
        RtlCopyMemory(uts.Release, (const VOID *)"5.15.0-lxrun", 12);
        RtlCopyMemory(uts.Version, (const VOID *)"#1 SMP lxrun", 12);
        RtlCopyMemory(uts.Machine, (const VOID *)"x86_64", 6);
        RtlCopyMemory(uts.DomainName, (const VOID *)"(none)", 6);

        __try
        {
            ProbeForWrite((PVOID)(ULONG_PTR)utsTarget, sizeof(uts), 4);
            RtlCopyMemory((PVOID)(ULONG_PTR)utsTarget, &uts, sizeof(uts));
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return (ULONG64)(-14);
        }

        return 0;
    }

    case LX_SYS_GETCWD:
    {
        static const char Cwd[] = "/";
        ULONG64 cwdBuffer = Parameters[1];
        ULONG64 cwdSize = Parameters[2];
        ULONG cwdNeeded = (ULONG)sizeof(Cwd);

        if (cwdBuffer == 0)
        {
            return (ULONG64)(-14);
        }

        if (cwdSize < cwdNeeded)
        {
            return (ULONG64)(-34);
        }

        __try
        {
            ProbeForWrite((PVOID)(ULONG_PTR)cwdBuffer, cwdNeeded, 1);
            RtlCopyMemory((PVOID)(ULONG_PTR)cwdBuffer, Cwd, cwdNeeded);
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return (ULONG64)(-14);
        }

        return cwdNeeded;
    }

    case LX_SYS_GETRANDOM:
    {
        ULONG64 randomBuffer = Parameters[1];
        ULONG64 randomLength = Parameters[2];
        LARGE_INTEGER systemTime;
        ULONGLONG seed;

        if (randomBuffer == 0 || randomLength == 0)
        {
            return (ULONG64)(-14);
        }

        if (randomLength > 256)
        {
            randomLength = 256;
        }

        KeQuerySystemTime(&systemTime);
        seed = (ULONGLONG)systemTime.QuadPart ^ (ULONGLONG)(ULONG_PTR)g_PicoProcessObject;

        __try
        {
            UCHAR temp[256];
            ULONG ri;

            for (ri = 0; ri < (ULONG)randomLength; ri++)
            {
                seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
                temp[ri] = (UCHAR)((seed >> 33) & 0xFF);
            }

            ProbeForWrite((PVOID)(ULONG_PTR)randomBuffer, (ULONG)randomLength, 1);
            RtlCopyMemory((PVOID)(ULONG_PTR)randomBuffer, temp, (ULONG)randomLength);
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return (ULONG64)(-14);
        }

        return (ULONG64)randomLength;
    }

    case LX_SYS_GETUID:
    case LX_SYS_GETEUID:
        return 0;

    case LX_SYS_GETGID:
    case LX_SYS_GETEGID:
        return 0;

    case LX_SYS_GETPID:
        return 1;

    case LX_SYS_GETPPID:
        return 0;

    case LX_SYS_GETTID:
        return 1;

    case LX_SYS_SET_ROBUST_LIST:
    case LX_SYS_SCHED_YIELD:
    case LX_SYS_MADVISE:
        return 0;

    case LX_SYS_MPROTECT:
    {
        ULONG64 protAddr = Parameters[1];
        ULONG64 protLen = Parameters[2];
        ULONG protFlags = (ULONG)Parameters[3];
        ULONG newProt = PAGE_READONLY;
        ULONG64 oldProt = 0;
        NTSTATUS mpStatus = STATUS_UNSUCCESSFUL;
        LX_APC_STATE mpApc;
        BOOLEAN mpAtt = FALSE;
        if (protFlags & 0x4u)
        {
            newProt = PAGE_EXECUTE_READWRITE;
        }
        else if (protFlags & 0x2u)
        {
            newProt = PAGE_READWRITE;
        }
        else if (protFlags & 0x1u)
        {
            newProt = PAGE_READONLY;
        }
        else
        {
            newProt = PAGE_NOACCESS;
        }
        protLen = (protLen + 0xFFF) & ~0xFFFull;
        if (protAddr == 0 || protLen == 0 || g_PicoProcessObject == NULL || g_LastPicoHandle == NULL)
        {
            return (ULONG64)(-22);
        }
        __try
        {
            KeStackAttachProcess(g_PicoProcessObject, (PVOID)&mpApc);
            mpAtt = TRUE;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            mpAtt = FALSE;
        }
        __try
        {
            if (g_ProtectEnable != 0)
            {
                mpStatus = ZwProtectVirtualMemory((HANDLE)g_LastPicoHandle, (PVOID *)(ULONG_PTR)&protAddr,
                                                  &protLen, newProt, (PULONG)&oldProt);
            }
            else
            {
                mpStatus = STATUS_SUCCESS;
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            mpStatus = STATUS_ACCESS_VIOLATION;
        }
        if (mpAtt)
        {
            __try
            {
                KeUnstackDetachProcess((PVOID)&mpApc);
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
            }
        }
        g_MmapDebug[5] = (ULONG64)mpStatus;
        /* mprotect 失败时宽容返回 0：Pico 的段权限不可随意改，但程序继续运行即可 */
        return 0;
    }
    case LX_SYS_MUNMAP:
        return LxSysMunmapDecoded(Context);

    case LX_SYS_GETTIMEOFDAY:
    {
        LX_LINUX_TIMEVAL tv;
        ULONG64 tvTarget = Parameters[1];

        if (tvTarget == 0)
        {
            tvTarget = Parameters[2];
        }

        LxGetUnixTimeval(&tv);

        if (tvTarget != 0)
        {
            __try
            {
                ProbeForWrite((PVOID)(ULONG_PTR)tvTarget, sizeof(tv), 4);
                RtlCopyMemory((PVOID)(ULONG_PTR)tvTarget, &tv, sizeof(tv));
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                return (ULONG64)(-14);
            }
        }

        return 0;
    }

    case LX_SYS_CLOCK_GETTIME:
    case LX_SYS_CLOCK_GETRES:
    {
        LX_LINUX_TIMESPEC ts;
        ULONG64 tsTarget = Parameters[2];

        if (tsTarget == 0)
        {
            tsTarget = Parameters[1];
        }

        LxGetUnixTimespec(&ts);

        if (tsTarget != 0)
        {
            __try
            {
                ProbeForWrite((PVOID)(ULONG_PTR)tsTarget, sizeof(ts), 4);
                RtlCopyMemory((PVOID)(ULONG_PTR)tsTarget, &ts, sizeof(ts));
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                return (ULONG64)(-14);
            }
        }

        return 0;
    }

    case LX_SYS_TIME:
    {
        LX_LINUX_TIMEVAL tv;
        ULONG64 timeTarget = Parameters[1];

        LxGetUnixTimeval(&tv);

        if (timeTarget != 0)
        {
            __try
            {
                ProbeForWrite((PVOID)(ULONG_PTR)timeTarget, sizeof(LONG64), 8);
                RtlCopyMemory((PVOID)(ULONG_PTR)timeTarget, &tv.Seconds, sizeof(LONG64));
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                return (ULONG64)(-14);
            }
        }

        return (ULONG64)tv.Seconds;
    }

    case LX_SYS_GETRLIMIT:
    {
        ULONG64 limitTarget = Parameters[2];

        if (limitTarget == 0)
        {
            limitTarget = Parameters[3];
        }

        if (limitTarget != 0)
        {
            ULONG64 limits[2];

            limits[0] = 0x7FFFFFFF;
            limits[1] = 0x7FFFFFFF;

            __try
            {
                ProbeForWrite((PVOID)(ULONG_PTR)limitTarget, sizeof(limits), 8);
                RtlCopyMemory((PVOID)(ULONG_PTR)limitTarget, limits, sizeof(limits));
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                return (ULONG64)(-14);
            }
        }

        return 0;
    }

    case LX_SYS_MKDIR:
    case LX_SYS_MKDIRAT:
    {
        CHAR mkdirPath[260];
        WCHAR mkdirNt[300];
        ULONG mkdirLength;
        ULONG64 mkdirArg;

        mkdirArg = (Number == LX_SYS_MKDIRAT) ? Parameters[2] : Parameters[1];

        mkdirLength = LxCopyLinuxPath(mkdirArg, mkdirPath, sizeof(mkdirPath));

        if (mkdirLength == 0)
        {
            return (ULONG64)(-14);
        }

        if (LxBuildNtPath(mkdirPath, mkdirNt, RTL_NUMBER_OF(mkdirNt)) == 0)
        {
            return (ULONG64)(-2);
        }

        return LxNtStatusToErrno(LxCreateDirectory(mkdirNt, (ULONG)Parameters[2]));
    }

    case LX_SYS_RMDIR:
    case LX_SYS_UNLINK:
    case LX_SYS_UNLINKAT:
    {
        CHAR removePath[260];
        WCHAR removeNt[300];
        ULONG removeLength;
        ULONG64 removeArg = Parameters[1];

        if (Number == LX_SYS_UNLINKAT)
        {
            removeArg = Parameters[2];
        }

        removeLength = LxCopyLinuxPath(removeArg, removePath, sizeof(removePath));

        if (removeLength == 0)
        {
            return (ULONG64)(-14);
        }

        if (LxBuildNtPath(removePath, removeNt, RTL_NUMBER_OF(removeNt)) == 0)
        {
            return (ULONG64)(-2);
        }

        return LxNtStatusToErrno(LxRemoveEntry(removeNt, Number == LX_SYS_RMDIR));
    }

    case LX_SYS_RENAME:
    case LX_SYS_RENAMEAT:
    {
        CHAR renameSource[260];
        CHAR renameTarget[260];
        WCHAR renameSourceNt[300];
        WCHAR renameTargetNt[300];
        ULONG64 sourceArg;
        ULONG64 targetArg;

        if (Number == LX_SYS_RENAMEAT)
        {
            sourceArg = Parameters[2];
            targetArg = Parameters[4];
        }
        else
        {
            sourceArg = Parameters[1];
            targetArg = Parameters[2];
        }

        if (LxCopyLinuxPath(sourceArg, renameSource, sizeof(renameSource)) == 0)
        {
            return (ULONG64)(-14);
        }

        if (LxCopyLinuxPath(targetArg, renameTarget, sizeof(renameTarget)) == 0)
        {
            return (ULONG64)(-14);
        }

        if (LxBuildNtPath(renameSource, renameSourceNt, RTL_NUMBER_OF(renameSourceNt)) == 0)
        {
            return (ULONG64)(-2);
        }

        if (LxBuildNtPath(renameTarget, renameTargetNt, RTL_NUMBER_OF(renameTargetNt)) == 0)
        {
            return (ULONG64)(-2);
        }

        return LxNtStatusToErrno(LxRenameEntry(renameSourceNt, renameTargetNt, TRUE));
    }

    case LX_SYS_UMASK:
    {
        ULONG previous = g_ReportedUmask;

        g_ReportedUmask = (ULONG)Parameters[1] & 0777u;
        return previous;
    }

    case LX_SYS_RT_SIGACTION:
    case LX_SYS_RT_SIGPROCMASK:
    case LX_SYS_SIGALTSTACK:
    case LX_SYS_RT_SIGPENDING:
    case LX_SYS_RT_SIGSUSPEND:
    case LX_SYS_RT_SIGRETURN:
    case LX_SYS_KILL:
    case LX_SYS_TGKILL:
    case LX_SYS_PAUSE:
    case LX_SYS_ALARM:
        return 0;

    case LX_SYS_FUTEX:
    {
        ULONG64 futexOperation = Parameters[2] & 0x7Fu;

        if (futexOperation == 0 || futexOperation == 9 || futexOperation == 10)
        {
            return 0;
        }

        if (futexOperation == 1 || futexOperation == 2 || futexOperation == 3)
        {
            return (ULONG64)(-11);
        }

        return 0;
    }

    case LX_SYS_EPOLL_CREATE:
    case LX_SYS_EPOLL_CREATE1:
    case LX_SYS_EVENTFD:
    case LX_SYS_EVENTFD2:
    {
        ULONG epollSlot;

        for (epollSlot = 0; epollSlot < LX_MAX_FD; epollSlot++)
        {
            if (!g_FdTable[epollSlot].Used)
            {
                break;
            }
        }

        if (epollSlot >= LX_MAX_FD)
        {
            return (ULONG64)(-24);
        }

        RtlZeroMemory(&g_FdTable[epollSlot], sizeof(g_FdTable[epollSlot]));
        g_FdTable[epollSlot].Used = TRUE;
        g_FdTable[epollSlot].IsDirectory = FALSE;
        g_FdTable[epollSlot].Handle = NULL;
        g_FdTable[epollSlot].OpenFlags = 0;
        g_FdTable[epollSlot].Offset = 0;
        RtlCopyMemory(g_FdTable[epollSlot].LinuxPath, (const VOID *)"/dev/epoll", 11);

        return (ULONG64)epollSlot;
    }

    case LX_SYS_EPOLL_CTL:
        return 0;

    case LX_SYS_EPOLL_WAIT:
        return (ULONG64)(-11);

    case LX_SYS_READLINK:
    case LX_SYS_READLINKAT:
    {
        static const CHAR SelfExe[] = "/mnt/c/Windows/mk.x64";
        ULONG64 linkBuffer;
        ULONG64 linkSize;
        ULONG linkLength = (ULONG)(sizeof(SelfExe) - 1);

        if (Number == LX_SYS_READLINKAT)
        {
            linkBuffer = Parameters[3];
            linkSize = Parameters[4];
        }
        else
        {
            linkBuffer = Parameters[2];
            linkSize = Parameters[3];
        }

        if (linkBuffer == 0)
        {
            return (ULONG64)(-14);
        }

        if (linkSize < linkLength)
        {
            return (ULONG64)(-22);
        }

        __try
        {
            ProbeForWrite((PVOID)(ULONG_PTR)linkBuffer, linkLength, 1);
            RtlCopyMemory((PVOID)(ULONG_PTR)linkBuffer, (const VOID *)SelfExe, linkLength);
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return (ULONG64)(-14);
        }

        return (ULONG64)linkLength;
    }

    case LX_SYS_STATFS:
    case LX_SYS_FSTATFS:
    {
        LX_LINUX_STATFS statfs;
        ULONG64 statfsTarget = Parameters[2];

        if (Number == LX_SYS_FSTATFS)
        {
            ULONG64 statfsFd = Parameters[1];

            if (statfsFd >= LX_MAX_FD || !g_FdTable[statfsFd].Used)
            {
                return (ULONG64)(-9);
            }

            statfsTarget = Parameters[2];
        }

        if (statfsTarget == 0)
        {
            return (ULONG64)(-14);
        }

        RtlZeroMemory(&statfs, sizeof(statfs));
        statfs.Type = 0x01021997;
        statfs.BlockSize = 4096;
        statfs.Blocks = 0x4000000;
        statfs.BlocksFree = 0x2000000;
        statfs.BlocksAvailable = 0x2000000;
        statfs.Files = 0x100000;
        statfs.FilesFree = 0x80000;
        statfs.FileSystemId = 0x4C585255;
        statfs.NameLength = 255;
        statfs.FragmentSize = 4096;

        __try
        {
            ProbeForWrite((PVOID)(ULONG_PTR)statfsTarget, sizeof(statfs), 8);
            RtlCopyMemory((PVOID)(ULONG_PTR)statfsTarget, &statfs, sizeof(statfs));
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return (ULONG64)(-14);
        }

        return 0;
    }

    case LX_SYS_WRITEV:
        return LxWritevCapture(Context);

    case LX_SYS_READV:
    {
        LX_SYSCALL_REGISTERS registers;
        LX_IOVEC *vectors;
        LX_APC_STATE apcState;
        BOOLEAN attached = FALSE;
        ULONG64 total = 0;
        ULONG64 error = 0;
        ULONG64 count;
        ULONG64 index;
        NTSTATUS status = LxDecodeSyscallRegisters(Context, &registers);
        if (!NT_SUCCESS(status))
        {
            return (ULONG64)(-14);
        }
        count = registers.Args[2];
        if (count > 1024)
        {
            return (ULONG64)(-22);
        }
        if (count == 0)
        {
            return 0;
        }
        vectors = (LX_IOVEC *)ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                            (SIZE_T)count * sizeof(LX_IOVEC), 'rVxL');
        if (vectors == NULL)
        {
            return (ULONG64)(-12);
        }
        __try
        {
            if (g_PicoProcessObject != NULL && PsGetCurrentProcess() != g_PicoProcessObject)
            {
                KeStackAttachProcess(g_PicoProcessObject, &apcState);
                attached = TRUE;
            }
            __try
            {
                ProbeForRead((PVOID)(ULONG_PTR)registers.Args[1],
                             (SIZE_T)count * sizeof(LX_IOVEC), 1);
                RtlCopyMemory(vectors, (PVOID)(ULONG_PTR)registers.Args[1],
                              (SIZE_T)count * sizeof(LX_IOVEC));
                for (index = 0; index < count; index++)
                {
                    if (vectors[index].Length > 0x7FFFF000ull - total)
                    {
                        error = (ULONG64)(-22);
                        break;
                    }
                    total += vectors[index].Length;
                }
                total = 0;
                for (index = 0; error == 0 && index < count; index++)
                {
                    ULONG64 received;
                    if (vectors[index].Length == 0)
                    {
                        continue;
                    }
                    ProbeForWrite((PVOID)(ULONG_PTR)vectors[index].Base,
                                  (SIZE_T)vectors[index].Length, 1);
                    received = LxReadFile((ULONG)registers.Args[0],
                                          (PVOID)(ULONG_PTR)vectors[index].Base,
                                          (ULONG)vectors[index].Length);
                    if ((LONG64)received < 0)
                    {
                        error = received;
                        break;
                    }
                    total += received;
                    if (received < vectors[index].Length)
                    {
                        break;
                    }
                }
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                error = (ULONG64)(-14);
            }
        }
        __finally
        {
            if (attached)
            {
                KeUnstackDetachProcess(&apcState);
            }
            ExFreePoolWithTag(vectors, 'rVxL');
        }
        return total != 0 ? total : error;
    }

    case LX_SYS_SOCKET:
    case LX_SYS_CONNECT:
    case LX_SYS_SENDTO:
    case LX_SYS_RECVFROM:
    case LX_SYS_SHUTDOWN:
    case LX_SYS_SETSOCKOPT:
    case LX_SYS_GETSOCKOPT:
        return (ULONG64)(-97);

    case LX_SYS_CLONE:
    case LX_SYS_FORK:
    case LX_SYS_VFORK:
    case LX_SYS_EXECVE:
        return (ULONG64)(-38);

    case LX_SYS_PRCTL:
    case LX_SYS_FSYNC:
    case LX_SYS_FDATASYNC:
    case LX_SYS_SYNC:
    case LX_SYS_FLOCK:
        return 0;

    case LX_SYS_FCNTL:
    {
        ULONG64 fcntlFd = Parameters[1];

        if (fcntlFd >= LX_MAX_FD || !g_FdTable[fcntlFd].Used)
        {
            return (ULONG64)(-9);
        }

        return 0;
    }

    case LX_SYS_DUP:
    {
        ULONG64 dupSource = Parameters[1];
        ULONG dupSlot;

        if (dupSource >= LX_MAX_FD || !g_FdTable[dupSource].Used)
        {
            return (ULONG64)(-9);
        }

        for (dupSlot = 0; dupSlot < LX_MAX_FD; dupSlot++)
        {
            if (!g_FdTable[dupSlot].Used)
            {
                break;
            }
        }

        if (dupSlot >= LX_MAX_FD)
        {
            return (ULONG64)(-24);
        }

        g_FdTable[dupSlot] = g_FdTable[dupSource];
        return (ULONG64)dupSlot;
    }

    case LX_SYS_DUP2:
    {
        ULONG64 dup2Source = Parameters[1];
        ULONG64 dup2Target = Parameters[2];

        if (dup2Source >= LX_MAX_FD || !g_FdTable[dup2Source].Used)
        {
            return (ULONG64)(-9);
        }

        if (dup2Target >= LX_MAX_FD)
        {
            return (ULONG64)(-9);
        }

        if (dup2Source == dup2Target)
        {
            return dup2Target;
        }

        if (g_FdTable[dup2Target].Used && g_FdTable[dup2Target].Handle != NULL)
        {
            if (dup2Target > 2)
            {
                ZwClose(g_FdTable[dup2Target].Handle);
            }

            RtlZeroMemory(&g_FdTable[dup2Target], sizeof(g_FdTable[dup2Target]));
        }

        g_FdTable[dup2Target] = g_FdTable[dup2Source];
        return dup2Target;
    }

    default:
        return (ULONG64)(-38);
    }
}

static NTSTATUS LxSysDispatch(PVOID Args)
{
    ULONG64 *argument = (ULONG64 *)Args;
    ULONG64 context;
    ULONG i;
    ULONG64 dispatchStackBefore = 0;
    ULONG64 dispatchStackAfter = 0;

    if (argument == NULL)
    {
        return 0;
    }
    dispatchStackBefore = (ULONG64)(ULONG_PTR)&dispatchStackAfter;
    if (g_SyscallCount == 0)
    {
        for (i = 0; i < 8; i++)
        {
            g_ArgsDump[i] = argument[i];
        }
    }
    context = argument[0];
    g_SyscallCount++;
    g_LastContext = context;
    if (g_SyscallCount > 512)
    {
        g_FuseTripped = g_SyscallCount;
        if (g_SuspendThreadFn != 0)
        {
            ULONG prev = 0;
            ((NTSTATUS (*)(PVOID, PULONG))g_SuspendThreadFn)(g_PicoThreadObject, &prev);
        }
    }
    if (g_SyscallCount <= 16)
    {
        g_DispatchStackSeq[g_SyscallCount - 1] = dispatchStackBefore;
        if (g_SyscallCount == 1)
        {
            g_DispatchStackFirst = dispatchStackBefore;
            g_Irql1 = (ULONG64)KeGetCurrentIrql();
            g_K24a1 = (ULONG64)*((PUCHAR)PsGetCurrentThread() + 0x24A);
            g_K1e4_1 = *(volatile LONG *)((PUCHAR)PsGetCurrentThread() + 0x1E4);
        }
        if (g_SyscallCount == 3)
        {
            g_Irql3 = (ULONG64)KeGetCurrentIrql();
        }
        if (g_SyscallCount == 5)
        {
            g_DispatchStack5 = dispatchStackBefore;
            g_Irql5 = (ULONG64)KeGetCurrentIrql();
            g_K24a5 = (ULONG64)*((PUCHAR)PsGetCurrentThread() + 0x24A);
            g_K1e4_5 = *(volatile LONG *)((PUCHAR)PsGetCurrentThread() + 0x1E4);
        }
        {
            ULONG64 msrLstar = 0;
            ULONG64 msrSfmask = 0;
            ULONG64 msrEfer = 0;

            __try
            {
                msrLstar = __readmsr(0xC0000082);
                msrSfmask = __readmsr(0xC0000084);
                msrEfer = __readmsr(0xC0000080);
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                msrEfer = 0xDEAD0009ull;
            }
            if (g_SyscallCount == 1)
            {
                g_MsrLstarFirst = msrLstar;
                g_MsrSfmaskFirst = msrSfmask;
                g_MsrEferFirst = msrEfer;
            }
            if (g_SyscallCount == 5)
            {
                g_MsrLstar5 = msrLstar;
                g_MsrSfmask5 = msrSfmask;
                g_MsrEfer5 = msrEfer;
            }
        }
    }

    if (context != 0)
    {
        ULONG64 *fields = (ULONG64 *)context;
        ULONG64 syscallNumber = fields[0x30 / 8];
        g_TraceRing[g_TraceIdx & 63] = syscallNumber;
        g_TraceRing[(g_TraceIdx + 1) & 63] = fields[LX_PARAM_BASE / 8];
        g_TraceRing[(g_TraceIdx + 2) & 63] = fields[LX_PARAM_BASE / 8 + 1];
        g_TraceIdx += 3;
        g_TraceTotal++;

        if (g_SyscallCount == 1)
        {
            for (i = 0; i < 64; i++)
            {
                g_ContextDump[i] = fields[i];
            }
        }

        if (g_SyscallHistoryCount < 32)
        {
            g_SyscallHistory[g_SyscallHistoryCount] = syscallNumber;
            g_SyscallHistoryCount++;
        }

        g_LastSyscallNo = syscallNumber;
        fields[0x30 / 8] = 0;
        {
            ULONG64 result = LxHandleSyscall(syscallNumber, &fields[LX_PARAM_BASE / 8], context);
            fields[0x30 / 8] = result;
            g_LastSyscallResult = result;
        }
    }
    return 0;
}

static VOID LxThreadExit(PVOID Args)
{
    UNREFERENCED_PARAMETER(Args);
    g_ThreadExitCount++;
}

static VOID LxProcessExit(PVOID Args)
{
    UNREFERENCED_PARAMETER(Args);
    g_ProcessExitCount++;
}

static ULONG64 g_ExceptionDump[8];
static ULONG g_ExceptionDumpDone = 0;

static ULONG64 g_ExcCode = 0;
static ULONG64 g_ExcAddress = 0;
static ULONG64 g_ExcMsr = 0;
static ULONG64 g_ExcArg0 = 0;
static ULONG64 g_ExcCr2 = 0;
static ULONG64 g_ExcRip = 0;
static ULONG64 g_ExcRsp = 0;
static ULONG64 g_ExcCountAt = 0;
static ULONG g_ExcRecordIdx = 0xFFFFFFFFu;
static ULONG64 g_ExcRecCode = 0;
static ULONG64 g_ExcRecAddr = 0;
static ULONG64 g_ExcRecNParam = 0;
static ULONG64 g_ExcRecInfo0 = 0;
static ULONG64 g_ExcRecInfo1 = 0;
static ULONG64 g_ExcRecProbe0 = 0;
static ULONG64 g_ExcRecProbe1 = 0;
static ULONG64 g_ExcArg1 = 0;
static ULONG64 g_ExcArg2 = 0;
static ULONG g_ExcContextStatus = 0xFFFFFFFFu;
static ULONG64 g_ExcCtxRip = 0;
static ULONG64 g_ExcCtxRsp = 0;
static ULONG64 g_ExcCtxRax = 0;
static ULONG64 g_ExcCtxRdi = 0;
static ULONG64 g_ExcTrapFrame = 0;
static ULONG64 g_ExcFrameWords[10] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
static ULONG64 g_ExcTailWords[8] = {0, 0, 0, 0, 0, 0, 0, 0};
static volatile ULONG g_ExcReturnValue = 0;
static ULONG64 g_ExcEscapePage = 0;
static ULONG64 g_ExcEscapeStatus = 0;
static ULONG64 g_ExcEscapeBase = 0;
static ULONG g_ExcEscapeReady = 0;
static ULONG64 g_ExcEscapeCount = 0;
static ULONG64 g_ExcRepeatRip = 0;
static ULONG g_ExcRepeatCount = 0;

static ULONG64 LxEnsureEscapePage(VOID)
{
    UCHAR stub[16];
    PVOID base = NULL;
    SIZE_T size = 0x1000;
    NTSTATUS st;

    if (g_ExcEscapeReady != 0)
    {
        return g_ExcEscapePage;
    }
    if (g_PicoProcessObject == NULL || g_LastPicoHandle == NULL)
    {
        return 0;
    }
    st = ZwAllocateVirtualMemory((HANDLE)g_LastPicoHandle, &base, 0, &size,
                                 MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    g_ExcEscapeStatus = (ULONG64)st | 0x500000000ull;
    g_ExcEscapeBase = (ULONG64)(ULONG_PTR)base;
    if (!NT_SUCCESS(st) || base == NULL)
    {
        g_ExcEscapeReady = 0xDEAD;
        return 0;
    }
    RtlZeroMemory(stub, sizeof(stub));
    stub[0] = 0xB8;
    stub[1] = 0xE7;
    stub[2] = 0x00;
    stub[3] = 0x00;
    stub[4] = 0x00;
    stub[5] = 0x0F;
    stub[6] = 0x05;
    stub[7] = 0xF4;
    RtlCopyMemory(base, stub, sizeof(stub));
    g_ExcEscapePage = (ULONG64)(ULONG_PTR)base;
    g_ExcEscapeReady = 1;
    return g_ExcEscapePage;
}

static ULONG64 g_ExcAddrSeq[4] = {0, 0, 0, 0};
static ULONG g_ExcFuseTripped = 0;
static KEVENT g_ExcParkEvent;
static ULONG g_ExcParkReady = 0;
static ULONG g_ExcParkCount = 0;
static VOID LxEnsureExcPark(VOID)
{
    if (InterlockedCompareExchange((LONG volatile *)&g_ExcParkReady, 1, 0) == 0)
    {
        KeInitializeEvent(&g_ExcParkEvent, NotificationEvent, FALSE);
        g_ExcParkReady = 2;
    }
}
static ULONG g_ExcFuseSuspended = 0;
static ULONG64 g_ExcChain[5] = {0, 0, 0, 0, 0};
static ULONG64 g_ExcChainMap[4] = {0, 0, 0, 0};
static ULONG64 g_ExcDynTags[24];
static ULONG64 g_ExcLInfo[8];
static ULONG64 g_ExcDynTail[4];

static ULONG64 LxReadMsrSafe(NTSTATUS *OutStatus)
{
    ULONG64 value = 0;

    if (OutStatus != NULL)
    {
        *OutStatus = 0xC0000001u;
    }

    __try
    {
        value = __readmsr(0xC0000100);

        if (OutStatus != NULL)
        {
            *OutStatus = 0;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        value = 0xDEAD0007ull;
    }

    return value;
}

static ULONG64 LxDispatchException(PEXCEPTION_RECORD Record, PVOID ExceptionFrame,
                                   PVOID TrapFrame, KPROCESSOR_MODE PreviousMode,
                                   BOOLEAN FirstChance)
{
    UNREFERENCED_PARAMETER(ExceptionFrame);
    UNREFERENCED_PARAMETER(PreviousMode);
    UNREFERENCED_PARAMETER(FirstChance);
    g_ExceptionCount++;
    if (g_ExceptionDumpDone == 0 && Record != NULL)
    {
        g_ExceptionDumpDone = 1;
        g_ExcCr2 = __readcr2();
        __try
        {
            ULONG index;
            g_ExcRecordIdx = 0;
            g_ExcRecCode = (ULONG)Record->ExceptionCode;
            g_ExcRecAddr = (ULONG64)(ULONG_PTR)Record->ExceptionAddress;
            g_ExcRecNParam = Record->NumberParameters;
            g_ExcRecInfo0 = Record->NumberParameters > 0 ? Record->ExceptionInformation[0] : 0;
            g_ExcRecInfo1 = Record->NumberParameters > 1 ? Record->ExceptionInformation[1] : 0;
            g_ExcCode = g_ExcRecCode;
            g_ExcAddress = g_ExcRecAddr;
            g_ExcArg0 = (ULONG)Record->ExceptionCode;
            g_ExcArg1 = Record->ExceptionFlags;
            g_ExcArg2 = g_ExcRecAddr;
            g_ExcTrapFrame = (ULONG64)(ULONG_PTR)TrapFrame;
            for (index = 0; index < 8; index++)
            {
                RtlCopyMemory(&g_ExceptionDump[index], (PUCHAR)Record + index * 8, 8);
            }
            if (TrapFrame != NULL)
            {
                ULONG64 frameRbp = 0;
                RtlCopyMemory(&g_ExcCtxRip, (PUCHAR)TrapFrame + 0x168, 8);
                RtlCopyMemory(&g_ExcCtxRsp, (PUCHAR)TrapFrame + 0x180, 8);
                RtlCopyMemory(&g_ExcCtxRax, (PUCHAR)TrapFrame + 0x30, 8);
                RtlCopyMemory(&g_ExcCtxRdi, (PUCHAR)TrapFrame + 0x148, 8);
                RtlCopyMemory(&frameRbp, (PUCHAR)TrapFrame + 0x158, 8);
                g_ExcChain[0] = frameRbp;
                if (frameRbp != 0 && PsGetCurrentProcess() == g_PicoProcessObject)
                {
                    ULONG64 slotValue = 0;
                    __try
                    {
                        RtlCopyMemory(&slotValue, (PVOID)(ULONG_PTR)(frameRbp - 0x98), 8);
                        g_ExcChain[1] = slotValue;
                        if (slotValue != 0)
                        {
                            ULONG64 inner = 0;
                            RtlCopyMemory(&inner, (PVOID)(ULONG_PTR)(slotValue + 0x28), 8);
                            g_ExcChain[2] = inner;
                            if (inner != 0)
                            {
                                ULONG64 infoSlot = 0;
                                ULONG64 mapAddr = 0;
                                ULONG64 mapName = 0;
                                ULONG64 mapLd = 0;
                                RtlCopyMemory(&infoSlot, (PVOID)(ULONG_PTR)(inner + 0x68), 8);
                                RtlCopyMemory(&mapAddr, (PVOID)(ULONG_PTR)inner, 8);
                                RtlCopyMemory(&mapName, (PVOID)(ULONG_PTR)(inner + 0x08), 8);
                                RtlCopyMemory(&mapLd, (PVOID)(ULONG_PTR)(inner + 0x10), 8);
                                g_ExcChain[3] = infoSlot;
                                g_ExcChainMap[0] = inner;
                                g_ExcChainMap[1] = mapAddr;
                                g_ExcChainMap[2] = mapName;
                                g_ExcChainMap[3] = mapLd;
                                g_ReadDebug[8] = frameRbp;
                                g_ReadDebug[9] = slotValue;
                                g_ReadDebug[10] = inner;
                                g_ReadDebug[11] = infoSlot;
                                g_MmapDebug[12] = inner;
                                g_MmapDebug[13] = mapAddr;
                                g_MmapDebug[14] = mapName;
                                g_MmapDebug[15] = mapLd;
                                {
                                    ULONG64 dynPtr = 0;
                                    ULONG64 tagIndex;
                                    ULONG64 dynamicBase = mapLd;
                                    g_ExcChainMap[0] = inner;
                                    for (tagIndex = 0; tagIndex < 24; tagIndex++)
                                    {
                                        RtlCopyMemory(&dynPtr,
                                                      (PVOID)(ULONG_PTR)(dynamicBase + tagIndex * 16),
                                                      sizeof(dynPtr));
                                        g_ExcDynTags[tagIndex] = dynPtr;
                                    }
                                    for (tagIndex = 0; tagIndex < 4; tagIndex++)
                                    {
                                        RtlCopyMemory(&dynPtr,
                                                      (PVOID)(ULONG_PTR)(mapLd + 0x100 + tagIndex * 8),
                                                      sizeof(dynPtr));
                                        g_ExcDynTail[tagIndex] = dynPtr;
                                    }
                                    for (tagIndex = 0; tagIndex < 8; tagIndex++)
                                    {
                                        RtlCopyMemory(&dynPtr,
                                                      (PVOID)(ULONG_PTR)(inner + 0x40 + tagIndex * 8),
                                                      sizeof(dynPtr));
                                        g_ExcLInfo[tagIndex] = dynPtr;
                                    }
                                }
                            }
                        }
                    }
                    __except (EXCEPTION_EXECUTE_HANDLER)
                    {
                        g_ExcChain[4] = 0xDEAD;
                    }
                }
            }
            g_ExcRip = g_ExcCtxRip;
            g_ExcRsp = g_ExcCtxRsp;
            g_ExcContextStatus = STATUS_SUCCESS;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            g_ExcContextStatus = (ULONG)GetExceptionCode();
        }
    }
    if (g_ExceptionCount <= RTL_NUMBER_OF(g_ExcAddrSeq) && Record != NULL)
    {
        g_ExcAddrSeq[g_ExceptionCount - 1] = (ULONG64)(ULONG_PTR)Record->ExceptionAddress;
    }
    if (g_ExcEscapeCount == 0 && Record != NULL && TrapFrame != NULL &&
        g_PicoProcessObject != NULL && PsGetCurrentProcess() == g_PicoProcessObject)
    {
        ULONG64 faultRip = (ULONG64)(ULONG_PTR)Record->ExceptionAddress;
        ULONG64 frameRip = 0;
        __try
        {
            RtlCopyMemory(&frameRip, (PUCHAR)TrapFrame + 0x168, sizeof(frameRip));
            if (faultRip <= (ULONG64)(ULONG_PTR)MmHighestUserAddress &&
                frameRip <= (ULONG64)(ULONG_PTR)MmHighestUserAddress)
            {
                g_ExcRepeatRip = faultRip;
                g_ExcRepeatCount++;
                if (g_ExcRepeatCount == 300)
                {
                    ULONG64 escape = LxEnsureEscapePage();
                    if (escape != 0)
                    {
                        ULONG64 exitNo = 231;
                        ULONG64 zero = 0;
                        RtlCopyMemory((PUCHAR)TrapFrame + 0x30, &exitNo, 8);
                        RtlCopyMemory((PUCHAR)TrapFrame + 0x168, &escape, 8);
                        RtlCopyMemory((PUCHAR)TrapFrame + 0x148, &zero, 8);
                        g_ExcEscapeCount++;
                    }
                }
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            g_ExcEscapeCount = 0xDEAD;
        }
    }
    return 0;
}

static VOID LxProcessTerminate(PVOID Args)
{
    UNREFERENCED_PARAMETER(Args);
    g_ProcessTerminateCount++;
}

static NTSTATUS LxWalkUserStack(PVOID Args)
{
    UNREFERENCED_PARAMETER(Args);
    return 0;
}

static ULONG64 LxProtectedRanges(PVOID Args)
{
    UNREFERENCED_PARAMETER(Args);
    return 0;
}

typedef struct _LX_PICO_ARGS
{
    ULONG64 ParentHandle;
    ULONG64 TokenHandle;
    ULONG64 PicoContext;
    ULONG64 Flags;
} LX_PICO_ARGS;

static PVOID LxFindKernelExport(PCWSTR Name)
{
    UNICODE_STRING name;

    RtlInitUnicodeString(&name, Name);
    return MmGetSystemRoutineAddress(&name);
}

static ULONG64 LxFindNtoskrnlBase(PDRIVER_OBJECT DriverObject)
{
    PVOID section;
    PLIST_ENTRY head;
    PLIST_ENTRY cur;
    UNICODE_STRING wanted1;
    UNICODE_STRING wanted2;
    ULONG guard;

    if (DriverObject == NULL)
    {
        return 0;
    }

    section = DriverObject->DriverSection;
    if (section == NULL)
    {
        return 0;
    }

    RtlInitUnicodeString(&wanted1, L"ntoskrnl.exe");
    RtlInitUnicodeString(&wanted2, L"ntkrnlmp.exe");

    head = (PLIST_ENTRY)section;
    cur = head->Flink;
    guard = 0;

    while (cur != head && guard < 512)
    {
        UCHAR *entry = (UCHAR *)cur;
        PVOID dllBase = *(PVOID *)(entry + LX_LDR_DLL_BASE);
        UNICODE_STRING *baseName = (UNICODE_STRING *)(entry + LX_LDR_BASE_NAME);

        if (baseName->Buffer != NULL && baseName->Length > 0)
        {
            if (RtlEqualUnicodeString(baseName, &wanted1, TRUE) ||
                RtlEqualUnicodeString(baseName, &wanted2, TRUE))
            {
                ULONG copyLen = baseName->Length / sizeof(WCHAR);

                if (copyLen > 16)
                {
                    copyLen = 16;
                }
                RtlCopyMemory(g_NtosFoundName, baseName->Buffer, copyLen * sizeof(WCHAR));
                g_NtosFoundNameLen = copyLen;

                {
                    ULONG k;

                    for (k = 0; k < 12; k++)
                    {
                        g_NtosEntryRaw[k] = *(ULONG64 *)(entry + k * 8);
                    }
                }

                return (ULONG64)dllBase;
            }
        }

        cur = cur->Flink;
        guard++;
    }

    return 0;
}

static void LxParseElfDynamic(const UCHAR *ImageData, ULONG ImageSize, const LX_ELF_LOAD *Load,
                              LX_ELF_DYNAMIC_INFO *Info)
{
    ULONG index;

    RtlZeroMemory(Info, sizeof(LX_ELF_DYNAMIC_INFO));

    if (ImageData == NULL || ImageSize == 0 || Load->PhdrCount == 0 || Load->PhdrEntrySize < 56)
    {
        return;
    }

    for (index = 0; index < Load->PhdrCount && index < 64; index++)
    {
        ULONG64 phdrOffset;
        const UCHAR *phdr;
        ULONG pType;
        ULONG64 pOffset;
        ULONG64 pVaddr;
        ULONG64 pFilesz;
        ULONG64 pMemsz;
        ULONG64 pAlign;

        if (Load->PhdrAddress >= Load->MinVaddr)
        {
            phdrOffset = (Load->PhdrAddress - Load->MinVaddr) + (ULONG64)index * Load->PhdrEntrySize;
        }
        else
        {
            break;
        }

        if (phdrOffset + 56 > ImageSize)
        {
            continue;
        }

        phdr = ImageData + phdrOffset;

        pType = *(const ULONG *)(phdr + 0);
        pVaddr = *(const ULONG64 *)(phdr + 16);
        pOffset = *(const ULONG64 *)(phdr + 8);
        pFilesz = *(const ULONG64 *)(phdr + 32);
        pMemsz = *(const ULONG64 *)(phdr + 40);
        pAlign = *(const ULONG64 *)(phdr + 48);

        if (pType == LX_PT_INTERP)
        {
            Info->HasInterp = 1;
            Info->InterpVaddr = pVaddr;
            Info->InterpOffset = pOffset;
            Info->InterpSize = (ULONG)pFilesz;
        }
        else if (pType == LX_PT_TLS)
        {
            Info->TlsVaddr = pVaddr;
            Info->TlsFileSize = pFilesz;
            Info->TlsMemSize = pMemsz;
            Info->TlsAlign = pAlign;
        }
        else if (pType == LX_PT_DYNAMIC)
        {
            Info->HasDynamic = 1;
            Info->DynamicVaddr = pVaddr;
            Info->DynamicOffset = pOffset;
            Info->DynamicSize = pFilesz;
        }
    }

    if (Info->HasDynamic == 0 || Info->DynamicOffset + 16 > ImageSize)
    {
        return;
    }


    for (index = 0; index < 128; index++)
    {
        ULONG64 entryOffset = Info->DynamicOffset + (ULONG64)index * 16;
        ULONG64 tagRaw2 = 0;
        ULONG64 dVal;

        if (entryOffset + 16 > ImageSize)
        {
            break;
        }

        {
            volatile UCHAR tagBuf[16];
            ULONG64 tagRaw = 0;
            volatile UCHAR *src = (volatile UCHAR *)(ImageData + entryOffset);
            ULONG bi;
            for (bi = 0; bi < 16; bi++)
            {
                tagBuf[bi] = src[bi];
            }
            dVal = 0;
            for (bi = 0; bi < 8; bi++)
            {
                dVal |= ((ULONG64)tagBuf[bi + 8]) << (bi * 8);
                tagRaw |= ((ULONG64)tagBuf[bi]) << (bi * 8);
            }
            tagRaw2 = tagRaw;
        }
        if (index < 16)
        {
            g_ParseTags[index * 2] = entryOffset;
            g_ParseTags[index * 2 + 1] = tagRaw2;
            g_ParseTags2[index] = dVal;
        }

        Info->DynamicCount++;

        if (tagRaw2 == LX_DT_NULL)
        {
            break;
        }

        if (tagRaw2 == LX_DT_NEEDED)
        {
            if (Info->NeededCount < LX_MAX_NEEDED)
            {
                Info->NeededOffsets[Info->NeededCount] = (ULONG)dVal;
                Info->NeededCount++;
            }
        }
        else if (tagRaw2 == LX_DT_STRTAB)
        {
            Info->StrTabVaddr = dVal;
        }
        else if (tagRaw2 == LX_DT_SYMTAB)
        {
            Info->SymTabVaddr = dVal;
        }
        else if (tagRaw2 == LX_DT_RELA)
        {
            Info->RelaVaddr = dVal;
        }
        else if (tagRaw2 == LX_DT_RELASZ)
        {
            Info->RelaSize = dVal;
        }
        else if (tagRaw2 == LX_DT_JMPREL)
        {
            Info->JmpRelVaddr = dVal;
        }
        else if (tagRaw2 == LX_DT_PLTRELSZ)
        {
            Info->JmpRelSize = dVal;
        }
        else if (tagRaw2 == LX_DT_PLTGOT)
        {
            Info->PltGotVaddr = dVal;
        }
        else if (tagRaw2 == LX_DT_INIT)
        {
            Info->InitVaddr = dVal;
        }
        else if (tagRaw2 == LX_DT_FINI)
        {
            Info->FiniVaddr = dVal;
        }
        else if (tagRaw2 == LX_DT_SONAME)
        {
            Info->SonameOffset = dVal;
        }
        else if (tagRaw2 == LX_DT_HASH)
        {
            Info->HashVaddr = dVal;
        }
        else if (tagRaw2 == LX_DT_RELR)
        {
            Info->RelrVaddr = dVal;
        }
        else if (tagRaw2 == LX_DT_RELRSZ)
        {
            Info->RelrSize = dVal;
        }
        else if (tagRaw2 == LX_DT_GNU_HASH)
        {
            Info->GnuHashVaddr = dVal;
        }
        else if (tagRaw2 == LX_DT_INIT_ARRAY)
        {
            Info->InitArrayVaddr = dVal;
        }
        else if (tagRaw2 == LX_DT_INIT_ARRAYSZ)
        {
            Info->InitArraySize = dVal;
        }
        else if (tagRaw2 == LX_DT_FINI_ARRAY)
        {
            Info->FiniArrayVaddr = dVal;
        }
        else if (tagRaw2 == LX_DT_FINI_ARRAYSZ)
        {
            Info->FiniArraySize = dVal;
        }
        else if (tagRaw2 == LX_DT_FLAGS)
        {
            Info->Flags = dVal;
        }
        else if (tagRaw2 == LX_DT_FLAGS_1)
        {
            Info->Flags1 = dVal;
        }
    }

    Info->RelaCount = Info->RelaSize / 24;
    Info->JmpRelCount = Info->JmpRelSize / 24;

    /* DT_GNU_HASH：glibc 真实库只提供它。用 bloom/symoffset 推算符号总数 */
    if (Info->GnuHashVaddr != 0 && Info->GnuHashVaddr >= Load->MinVaddr && Info->SymCountFromHash == 0 && Info->HashVaddr == 0)
    {
        ULONG64 gnuOffset = Info->GnuHashVaddr - Load->MinVaddr;
        if (gnuOffset + 16 <= ImageSize)
        {
            ULONG nbuckets = *(const ULONG *)(ImageData + gnuOffset);
            ULONG symoffset = *(const ULONG *)(ImageData + gnuOffset + 4);
            ULONG bloomSize = *(const ULONG *)(ImageData + gnuOffset + 8);
            if (nbuckets > 0 && nbuckets < 65536 && bloomSize > 0 && bloomSize < 1024)
            {
                ULONG64 bucketsOff = gnuOffset + 16 + (ULONG64)bloomSize * 8;
                if (bucketsOff + (ULONG64)nbuckets * 4 <= ImageSize)
                {
                    ULONG maxBucket = 0;
                    ULONG bi;
                    for (bi = 0; bi < nbuckets; bi++)
                    {
                        ULONG v = *(const ULONG *)(ImageData + bucketsOff + bi * 4);
                        if (v > maxBucket)
                        {
                            maxBucket = v;
                        }
                    }
                    if (maxBucket == 0)
                    {
                        Info->SymCountFromHash = symoffset;
                    }
                    else if (maxBucket >= symoffset)
                    {
                        /* 沿 chain 走到链尾（低位为 1 即为终止项） */
                        ULONG64 chainBase = bucketsOff + (ULONG64)nbuckets * 4;
                        ULONG idx = maxBucket;
                        ULONG guard = 0;
                        while (idx >= symoffset && idx < 4096 && guard < 8192)
                        {
                            ULONG64 entOff = chainBase + (ULONG64)(idx - symoffset) * 4;
                            if (entOff + 4 > ImageSize)
                            {
                                break;
                            }
                            if (*(const ULONG *)(ImageData + entOff) & 1u)
                            {
                                idx++;
                                break;
                            }
                            idx++;
                            guard++;
                        }
                        if (idx > 0 && idx < 4096)
                        {
                            Info->SymCountFromHash = idx;
                        }
                    }
                }
            }
        }
    }

    if (Info->HashVaddr != 0 && Info->HashVaddr >= Load->MinVaddr)
    {
        ULONG64 hashOffset = Info->HashVaddr - Load->MinVaddr;

        if (hashOffset + 8 <= ImageSize)
        {
            ULONG nchain = *(const ULONG *)(ImageData + hashOffset + 4);

            if (nchain > 0 && nchain < 4096)
            {
                Info->SymCountFromHash = nchain;
            }
        }
    }
    g_ParseDbgStrTab = Info->StrTabVaddr;
    /* PIE 场景：probe 已把段 vaddr 抬高，但 .dynamic 里的 vaddr 仍是相对值，
       统一补上 MinVaddr（仅当尚未抬高时）。 */
    g_ParseDbgMinVaddr = Load->MinVaddr;
    g_ParseDbgImageSize = ImageSize;
    g_ParseDbgDynOff = Info->DynamicOffset;
    g_ParseDbgDynOff = Info->StrTabVaddr;
    if (Load->MinVaddr != 0)
    {
        ULONG64 mv = Load->MinVaddr;
        if (Info->StrTabVaddr != 0 && Info->StrTabVaddr < mv)
        {
            Info->StrTabVaddr += mv;
        }
        if (Info->SymTabVaddr != 0 && Info->SymTabVaddr < mv)
        {
            Info->SymTabVaddr += mv;
        }
        if (Info->RelaVaddr != 0 && Info->RelaVaddr < mv)
        {
            Info->RelaVaddr += mv;
        }
        if (Info->JmpRelVaddr != 0 && Info->JmpRelVaddr < mv)
        {
            Info->JmpRelVaddr += mv;
        }
        if (Info->GnuHashVaddr != 0 && Info->GnuHashVaddr < mv)
        {
            Info->GnuHashVaddr += mv;
        }
        if (Info->HashVaddr != 0 && Info->HashVaddr < mv)
        {
            Info->HashVaddr += mv;
        }
        if (Info->PltGotVaddr != 0 && Info->PltGotVaddr < mv)
        {
            Info->PltGotVaddr += mv;
        }
    }
}

static NTSTATUS LxWritePicoMemory(PEPROCESS TargetProcess, ULONG64 Address, const VOID *LocalBuffer, ULONG Length)
{
    SIZE_T written = 0;
    NTSTATUS status;

    if (TargetProcess == NULL || LocalBuffer == NULL || Length == 0)
    {
        return STATUS_INVALID_PARAMETER;
    }

    status = MmCopyVirtualMemory(PsGetCurrentProcess(), (PVOID)LocalBuffer, TargetProcess,
                                 (PVOID)(ULONG_PTR)Address, (SIZE_T)Length, KernelMode, &written);

    if (!NT_SUCCESS(status))
    {
        g_LastRelocKernelStatus = (ULONG)status;
        return status;
    }

    if (written != Length)
    {
        g_LastRelocKernelStatus = 0xC0000001u;
        return STATUS_UNSUCCESSFUL;
    }

    g_LastRelocKernelStatus = 0;

    return STATUS_SUCCESS;
}

static void LxApplyRelocations(const UCHAR *ImageData, ULONG ImageSize, const LX_ELF_LOAD *Load,
                               const LX_ELF_DYNAMIC_INFO *Info, PEPROCESS TargetProcess, LX_RELOC_STATS *Stats)
{
    ULONG pass;
    ULONG limit;

    RtlZeroMemory(Stats, sizeof(LX_RELOC_STATS));

    if (ImageData == NULL || ImageSize == 0 || TargetProcess == NULL || Load->MinVaddr == 0)
    {
        return;
    }

    limit = LX_MAX_RELOCATIONS;

    for (pass = 0; pass < 2; pass++)
    {
        ULONG64 tableOffset;
        ULONG64 tableSize;
        ULONG entryCount;
        ULONG entryIndex;

        if (pass == 0)
        {
            if (Info->RelaVaddr == 0 || Info->RelaSize == 0)
            {
                continue;
            }

            tableOffset = Info->RelaVaddr - Load->MinVaddr;
            tableSize = Info->RelaSize;
        }
        else
        {
            if (Info->JmpRelVaddr == 0 || Info->JmpRelSize == 0)
            {
                continue;
            }

            if (Info->JmpRelVaddr == Info->RelaVaddr && Info->JmpRelSize == Info->RelaSize)
            {
                continue;
            }

            tableOffset = Info->JmpRelVaddr - Load->MinVaddr;
            tableSize = Info->JmpRelSize;
        }

        if (tableOffset >= ImageSize)
        {
            continue;
        }

        entryCount = (ULONG)(tableSize / sizeof(LX_ELF_RELA));

        if (entryCount > limit)
        {
            entryCount = limit;
        }

        for (entryIndex = 0; entryIndex < entryCount; entryIndex++)
        {
            ULONG64 entryOffset = tableOffset + (ULONG64)entryIndex * sizeof(LX_ELF_RELA);
            LX_ELF_RELA rela;
            ULONG relocType;
            ULONG64 targetAddress;
            ULONG64 newValue;
            NTSTATUS writeStatus;

            if (entryOffset + sizeof(LX_ELF_RELA) > ImageSize)
            {
                break;
            }

            RtlCopyMemory(&rela, ImageData + entryOffset, sizeof(LX_ELF_RELA));

            relocType = (ULONG)(rela.Info & 0xFFFFFFFFull);
            targetAddress = Load->MinVaddr + rela.Offset;

            Stats->TotalCount++;

            if (relocType == LX_R_X86_64_NONE)
            {
                continue;
            }

            if (relocType == LX_R_X86_64_RELATIVE)
            {
                newValue = Load->MinVaddr + (ULONG64)rela.Addend;
                Stats->RelativeCount++;
            }
            else if (relocType == LX_R_X86_64_JUMP_SLOT)
            {
                newValue = 0;
                Stats->JumpSlotCount++;
            }
            else if (relocType == LX_R_X86_64_GLOB_DAT)
            {
                newValue = 0;
                Stats->GlobDatCount++;
            }
            else
            {
                Stats->UnsupportedCount++;
                continue;
            }

            if (Stats->FirstOffset == 0)
            {
                Stats->FirstOffset = rela.Offset;
                Stats->FirstAddend = (ULONG64)rela.Addend;
                Stats->FirstWritten = newValue;
            }

            writeStatus = LxWritePicoMemory(TargetProcess, targetAddress, &newValue, sizeof(newValue));

            Stats->FirstWriteStatus = writeStatus;

            if (!NT_SUCCESS(writeStatus))
            {
                Stats->WriteFailCount++;
                continue;
            }

            if (Stats->FirstReadBack == 0)
            {
                ULONG64 readBack = 0;
                SIZE_T copied = 0;
                NTSTATUS readStatus;

                readStatus = MmCopyVirtualMemory(TargetProcess, (PVOID)(ULONG_PTR)targetAddress,
                                                 PsGetCurrentProcess(), &readBack, sizeof(readBack),
                                                 KernelMode, &copied);

                if (NT_SUCCESS(readStatus) && copied == sizeof(readBack))
                {
                    Stats->FirstReadBack = readBack;
                }
                else
                {
                    Stats->FirstReadBack = 0xFFFFFFFFDEADBEEFull;
                }
            }
        }
    }
}

static void LxDumpSymbols(const UCHAR *ImageData, ULONG ImageSize, const LX_ELF_LOAD *Load,
                          const LX_ELF_DYNAMIC_INFO *Info, LX_SYMBOL_INFO *Symbols)
{
    ULONG64 relaOffset;
    ULONG relaCount;
    ULONG index;
    ULONG64 strTabOffset;
    ULONG64 symTabOffset;

    RtlZeroMemory(Symbols, sizeof(LX_SYMBOL_INFO));

    if (ImageData == NULL || ImageSize == 0 || Load->MinVaddr == 0)
    {
        return;
    }

    Symbols->SymTabVaddr = Info->SymTabVaddr;
    Symbols->StrTabVaddr = Info->StrTabVaddr;

    if (Info->SymTabVaddr != 0 && Info->SymTabVaddr >= Load->MinVaddr)
    {
        symTabOffset = Info->SymTabVaddr - Load->MinVaddr;
    }
    else
    {
        symTabOffset = 0;
    }

    if (Info->StrTabVaddr != 0 && Info->StrTabVaddr >= Load->MinVaddr)
    {
        strTabOffset = Info->StrTabVaddr - Load->MinVaddr;

        if (strTabOffset < ImageSize)
        {
            Symbols->StrTabReadable = 1;
            Symbols->StrTabStatus = 0;
        }
        else
        {
            Symbols->StrTabReadable = 0;
            Symbols->StrTabStatus = 0xC0000001u;
        }
    }
    else
    {
        strTabOffset = 0;
        Symbols->StrTabReadable = 0;
        Symbols->StrTabStatus = Info->StrTabVaddr == 0 ? 0xC0000225u : 0xC0000001u;
    }

    if (Info->RelaVaddr == 0 || Info->RelaSize == 0 || Info->RelaVaddr < Load->MinVaddr)
    {
        return;
    }

    relaOffset = Info->RelaVaddr - Load->MinVaddr;

    if (relaOffset >= ImageSize)
    {
        return;
    }

    relaCount = (ULONG)(Info->RelaSize / sizeof(LX_ELF_RELA));

    if (relaCount > LX_MAX_SYMBOLS)
    {
        Symbols->Truncated = 1;
        relaCount = LX_MAX_SYMBOLS;
    }

    Symbols->TotalSyms = (ULONG)(Info->RelaSize / sizeof(LX_ELF_RELA));

    for (index = 0; index < relaCount; index++)
    {
        ULONG64 entryOffset = relaOffset + (ULONG64)index * sizeof(LX_ELF_RELA);
        LX_ELF_RELA rela;
        ULONG symIndex;
        LX_SYMBOL_ENTRY *entry;

        if (entryOffset + sizeof(LX_ELF_RELA) > ImageSize)
        {
            break;
        }

        RtlCopyMemory(&rela, ImageData + entryOffset, sizeof(LX_ELF_RELA));

        entry = &Symbols->Entries[Symbols->DumpedCount];
        entry->RelocOffset = (ULONG)rela.Offset;
        entry->RelocAddend = (ULONG64)rela.Addend;

        symIndex = (ULONG)(rela.Info >> 32);

        if (symTabOffset != 0 && symIndex != 0)
        {
            ULONG64 symEntryOffset = symTabOffset + (ULONG64)symIndex * sizeof(LX_ELF_SYM);

            if (symEntryOffset + sizeof(LX_ELF_SYM) <= ImageSize)
            {
                LX_ELF_SYM sym;

                RtlCopyMemory(&sym, ImageData + symEntryOffset, sizeof(LX_ELF_SYM));

                entry->NameOffset = sym.NameOffset;

                if (Symbols->StrTabReadable && sym.NameOffset != 0)
                {
                    ULONG64 nameOffset = strTabOffset + sym.NameOffset;
                    ULONG charIndex;

                    if (Symbols->DumpedCount == 1)
                    {
                        Symbols->NameFileOffset = nameOffset;
                        Symbols->NameByte0 = (ULONG)ImageData[nameOffset];

                        if (nameOffset + 1 < ImageSize)
                        {
                            Symbols->NameByte1 = (ULONG)ImageData[nameOffset + 1];
                        }
                    }

                    if (nameOffset < ImageSize)
                    {
                        for (charIndex = 0; charIndex + 1 < LX_MAX_SYMBOL_NAME; charIndex++)
                        {
                            ULONG64 pos = nameOffset + charIndex;

                            if (pos >= ImageSize)
                            {
                                break;
                            }

                            entry->Name[charIndex] = (CHAR)ImageData[pos];

                            if (entry->Name[charIndex] == 0)
                            {
                                break;
                            }
                        }

                        entry->Name[LX_MAX_SYMBOL_NAME - 1] = 0;
                    }
                }
            }
        }

        Symbols->DumpedCount++;
    }
}

static const LX_SYMBOL_BINDING g_SymbolTable[] = {
    { "write", LX_SYS_WRITE },
    { "read", LX_SYS_READ },
    { "open", LX_SYS_OPEN },
    { "openat", LX_SYS_OPENAT },
    { "close", LX_SYS_CLOSE },
    { "_exit", LX_SYS_EXIT },
    { "exit", LX_SYS_EXIT },
    { "exit_group", LX_SYS_EXIT_GROUP },
    { "lseek", LX_SYS_LSEEK },
    { "brk", LX_SYS_BRK },
    { "mmap", LX_SYS_MMAP },
    { "munmap", LX_SYS_MUNMAP },
    { "mprotect", LX_SYS_MPROTECT },
    { "fstat", LX_SYS_FSTAT },
    { "stat", LX_SYS_STAT },
    { "lstat", LX_SYS_LSTAT },
    { "getpid", LX_SYS_GETPID },
    { "getuid", LX_SYS_GETUID },
    { "geteuid", LX_SYS_GETEUID },
    { "getgid", LX_SYS_GETGID },
    { "getegid", LX_SYS_GETEGID },
    { "uname", LX_SYS_UNAME },
    { "getcwd", LX_SYS_GETCWD },
    { "gettimeofday", LX_SYS_GETTIMEOFDAY },
    { "clock_gettime", LX_SYS_CLOCK_GETTIME },
    { "time", LX_SYS_TIME },
    { "access", LX_SYS_ACCESS },
    { "readlink", LX_SYS_READLINK },
    { "rt_sigaction", LX_SYS_RT_SIGACTION },
    { "rt_sigprocmask", LX_SYS_RT_SIGPROCMASK },
    { "arch_prctl", LX_SYS_ARCH_PRCTL },
    { "set_tid_address", LX_SYS_SET_TID_ADDRESS },
    { "set_robust_list", LX_SYS_SET_ROBUST_LIST },
    { "getrandom", LX_SYS_GETRANDOM },
    { "futex", LX_SYS_FUTEX },
    { "execve", LX_SYS_EXECVE },
    { "ioctl", LX_SYS_IOCTL },
    { "fcntl", LX_SYS_FCNTL },
    { "dup", LX_SYS_DUP },
    { "dup2", LX_SYS_DUP2 },
    { "pipe", LX_SYS_PIPE },
    { "mkdir", LX_SYS_MKDIR },
    { "unlink", LX_SYS_UNLINK },
    { "rename", LX_SYS_RENAME },
    { "getdents64", LX_SYS_GETDENTS64 },
    { "statfs", LX_SYS_STATFS },
    { "writev", LX_SYS_WRITEV },
    { "readv", LX_SYS_READV },
    { "prctl", LX_SYS_PRCTL },
    { "madvise", LX_SYS_MADVISE },
    { "sched_yield", LX_SYS_SCHED_YIELD },
    { "nanosleep", LX_SYS_NANOSLEEP }
};

static ULONG LxLookupSyscallForSymbol(const char *Name)
{
    ULONG index;
    ULONG count = sizeof(g_SymbolTable) / sizeof(g_SymbolTable[0]);

    if (Name == NULL || Name[0] == 0)
    {
        return 0;
    }

    for (index = 0; index < count; index++)
    {
        const char *left = g_SymbolTable[index].Name;
        const char *right = Name;
        BOOLEAN matched = TRUE;

        while (*left != 0 || *right != 0)
        {
            if (*left != *right)
            {
                matched = FALSE;
                break;
            }

            left++;
            right++;
        }

        if (matched)
        {
            return g_SymbolTable[index].SyscallNumber;
        }
    }

    return 0;
}

static ULONG LxBuildStubCode(ULONG SyscallNumber, UCHAR *StubBuffer)
{
    ULONG size = 0;

    StubBuffer[size++] = 0xB8;
    StubBuffer[size++] = (UCHAR)(SyscallNumber & 0xFF);
    StubBuffer[size++] = (UCHAR)((SyscallNumber >> 8) & 0xFF);
    StubBuffer[size++] = (UCHAR)((SyscallNumber >> 16) & 0xFF);
    StubBuffer[size++] = (UCHAR)((SyscallNumber >> 24) & 0xFF);

    StubBuffer[size++] = 0x0F;
    StubBuffer[size++] = 0x05;
    StubBuffer[size++] = 0xC3;

    return size;
}

static BOOLEAN LxStringEqual(const char *Left, const char *Right)
{
    if (Left == NULL || Right == NULL)
    {
        return FALSE;
    }

    while (*Left != 0 || *Right != 0)
    {
        if (*Left != *Right)
        {
            return FALSE;
        }

        Left++;
        Right++;
    }

    return TRUE;
}

static void LxCopyString(CHAR *Dest, const char *Src, ULONG DestSize)
{
    ULONG index;

    if (Dest == NULL || Src == NULL || DestSize == 0)
    {
        return;
    }

    for (index = 0; index + 1 < DestSize; index++)
    {
        Dest[index] = Src[index];

        if (Src[index] == 0)
        {
            return;
        }
    }

    Dest[DestSize - 1] = 0;
}

static void LxGlobalTableReset(LX_GLOBAL_TABLE *Table)
{
    if (Table == NULL)
    {
        return;
    }

    RtlZeroMemory(Table, sizeof(LX_GLOBAL_TABLE));
    Table->Capacity = LX_MAX_GLOBAL_SYMBOLS;
}

static BOOLEAN LxGlobalTableAdd(LX_GLOBAL_TABLE *Table, const char *Name, ULONG64 Address,
                                ULONG LibIndex, ULONG IsFunction, ULONG Source)
{
    LX_GLOBAL_SYMBOL *slot;
    ULONG index;

    if (Table == NULL || Name == NULL || Name[0] == 0 || Address == 0)
    {
        return FALSE;
    }

    for (index = 0; index < Table->Count; index++)
    {
        if (LxStringEqual(Table->Entries[index].Name, Name))
        {
            if (Source >= 2 && Table->Entries[index].Source < 2)
            {
                Table->Entries[index].Address = Address;
                Table->Entries[index].LibIndex = LibIndex;
                Table->Entries[index].IsFunction = IsFunction;
                Table->Entries[index].Source = Source;
                return TRUE;
            }
            return FALSE;
        }
    }

    if (Table->Count >= Table->Capacity)
    {
        return FALSE;
    }

    slot = &Table->Entries[Table->Count];

    LxCopyString(slot->Name, Name, LX_MAX_SYMBOL_NAME);
    slot->Address = Address;
    slot->LibIndex = LibIndex;
    slot->IsFunction = IsFunction;
    slot->Source = Source;

    Table->Count++;

    return TRUE;
}

static ULONG64 LxGlobalTableLookup(LX_GLOBAL_TABLE *Table, const char *Name, ULONG *OutLibIndex)
{
    ULONG index;

    if (Table == NULL || Name == NULL || Name[0] == 0)
    {
        return 0;
    }

    Table->ProbeCount++;

    for (index = 0; index < Table->Count; index++)
    {
        if (LxStringEqual(Table->Entries[index].Name, Name))
        {
            Table->ProbeHit++;
            LxCopyString(Table->LastHitName, Name, LX_MAX_SYMBOL_NAME);
            Table->LastHitAddress = Table->Entries[index].Address;

            if (OutLibIndex != NULL)
            {
                *OutLibIndex = Table->Entries[index].LibIndex;
            }

            return Table->Entries[index].Address;
        }
    }

    if (Table->LastMissName[0] == 0)
    {
        LxCopyString(Table->LastMissName, Name, LX_MAX_SYMBOL_NAME);
    }

    return 0;
}

static ULONG64 LxReadUserU64(PEPROCESS TargetProcess, ULONG64 Address, NTSTATUS *OutStatus)
{
    ULONG64 value = 0;
    SIZE_T copied = 0;
    NTSTATUS status;

    if (OutStatus != NULL)
    {
        *OutStatus = STATUS_INVALID_PARAMETER;
    }

    if (TargetProcess == NULL || Address == 0)
    {
        return 0;
    }

    status = MmCopyVirtualMemory(TargetProcess, (PVOID)(ULONG_PTR)Address,
                                 PsGetCurrentProcess(), &value, sizeof(value), KernelMode, &copied);
    if (!NT_SUCCESS(status) || copied != sizeof(value))
    {
        if (OutStatus != NULL)
        {
            *OutStatus = NT_SUCCESS(status) ? 0xC0000001u : status;
        }

        return 0;
    }

    if (OutStatus != NULL)
    {
        *OutStatus = STATUS_SUCCESS;
    }

    return value;
}

static void LxInstallBuiltins(PEPROCESS TargetProcess, ULONG64 AreaBase, LX_GLOBAL_TABLE *Globals, LX_BUILTIN_STATS *Stats);

void LxSetupTls(PEPROCESS TargetProcess, ULONG64 StubAreaBase, LX_LIB_STATS *Stats)
{
    ULONG64 blockBase;
    UCHAR *tcb;
    ULONG index;
    ULONG allocated = 0;
    ULONG totalSize;
    SIZE_T written = 0;

    g_GotEnterTls = LxReadUserU64(TargetProcess, 0x401C10ull, NULL);
    g_TlsEntered = 1;
    g_TlsInStubBase = StubAreaBase;
    g_TlsInTarget = (TargetProcess != NULL) ? 1 : 0;
    g_TlsInStats = (ULONG64)(ULONG_PTR)Stats;
    g_TlsInLibsUsed = (Stats != NULL) ? Stats->Libs[1].Used : 0xDEAD;
    g_TlsInLibsMemsz = (Stats != NULL) ? Stats->Libs[1].TlsMemSize : 0xDEAD;
    g_TlsInLibsBase = (Stats != NULL) ? Stats->Libs[1].BaseAddress : 0xDEAD;
    if (TargetProcess == NULL || StubAreaBase == 0 || Stats == NULL)
    {
        return;
    }
    totalSize = LX_TLS_TCB_SIZE + LX_TLS_BLOCK_MAX;
    tcb = (UCHAR *)ExAllocatePoolWithTag(NonPagedPool, totalSize, (ULONG)'slTx');
    if (tcb == NULL)
    {
        return;
    }
    RtlZeroMemory(tcb, totalSize);
    blockBase = StubAreaBase + LX_TLS_AREA_OFFSET;
    if (g_ElfBase != 0)
    {
        blockBase = g_ElfBase + 0x10000ull;
        g_TlsInElfBss = 1;
    }

    for (index = 0; index < LX_MAX_LIBS; index++)
    {
        LX_LIB_ENTRY *entry = &Stats->Libs[index];
        ULONG64 libTlsOffset;
        if (entry->Used == 0 || entry->TlsMemSize == 0 || entry->BaseAddress == 0)
        {
            continue;
        }
        libTlsOffset = (ULONG64)allocated;
        if (libTlsOffset + entry->TlsMemSize > LX_TLS_BLOCK_MAX)
        {
            break;
        }
        g_TlsCopyAttempted = 1;
        g_TlsCopySrc = entry->BaseAddress + entry->TlsVaddr;
        g_TlsCopyLen = entry->TlsFileSize;
        if (entry->TlsFileSize > 0 && entry->TlsFileSize <= entry->TlsMemSize)
        {
            NTSTATUS copyStatus;
            __try
            {
                copyStatus = MmCopyVirtualMemory(TargetProcess,
                                                 (PVOID)(ULONG_PTR)(entry->BaseAddress + entry->TlsVaddr),
                                                 PsGetCurrentProcess(),
                                                 tcb + LX_TLS_TCB_SIZE + libTlsOffset,
                                                 (SIZE_T)entry->TlsFileSize,
                                                 KernelMode, &written);
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                copyStatus = 0xE0000001;
            }
            g_TlsCopyStatus = (ULONG64)copyStatus;
            if (!NT_SUCCESS(copyStatus))
            {
                continue;
            }
        }
        entry->TlsOffset = libTlsOffset;
        entry->TlsBlockBase = blockBase;
        entry->TlsAllocated = 1;
        allocated += (ULONG)entry->TlsMemSize;
        allocated = (allocated + 7) & ~7u;
    }

    if (allocated == 0)
    {
        ExFreePoolWithTag(tcb, (ULONG)'slTx');
        return;
    }

    *(ULONG64 *)(tcb + 0x00) = blockBase;
    *(ULONG64 *)(tcb + 0x10) = blockBase;
    *(ULONG64 *)(tcb + 0x28) = 0x5A5A0000A5A50000ull;

    __try
    {
        NTSTATUS headStatus;
        g_GotPreWrite = LxReadUserU64(TargetProcess, 0x401C10ull, NULL);
        headStatus = LxWritePicoMemory(TargetProcess, blockBase, tcb, 0x40);
        g_TlsHeadStatus = (ULONG64)headStatus;
        g_TlsHeadAddr = blockBase;
        g_GotPostWrite = LxReadUserU64(TargetProcess, 0x401C10ull, NULL);
        if (NT_SUCCESS(headStatus))
        {
            NTSTATUS dataStatus;
            dataStatus = LxWritePicoMemory(TargetProcess,
                                           blockBase + LX_TLS_TCB_SIZE,
                                           tcb + LX_TLS_TCB_SIZE,
                                           allocated);
            g_TlsDataStatus = (ULONG64)dataStatus;
            if (NT_SUCCESS(dataStatus))
            {
                ULONG libIndex2;

                g_TlsBlockBase = blockBase;
                g_TlsBlockSize = LX_TLS_TCB_SIZE + allocated;
                g_TlsSetupDone = 1;

                for (libIndex2 = 0; libIndex2 < LX_MAX_LIBS; libIndex2++)
                {
                    LX_LIB_ENTRY *tlsEntry = &Stats->Libs[libIndex2];
                    ULONG tpoffIndex;

                    if (tlsEntry->Used == 0 || tlsEntry->TlsAllocated == 0 || tlsEntry->TpoffCount == 0)
                    {
                        continue;
                    }

                    for (tpoffIndex = 0; tpoffIndex < tlsEntry->TpoffCount; tpoffIndex++)
                    {
                        ULONG64 slotAddress = tlsEntry->BaseAddress + tlsEntry->TpoffOffsets[tpoffIndex];
                        ULONG64 slotValue = LxReadUserU64(TargetProcess, slotAddress, NULL);
                        ULONG64 newValue = slotValue + (ULONG64)tlsEntry->TlsOffset;

                        if (NT_SUCCESS(LxWritePicoMemory(TargetProcess, slotAddress, &newValue, sizeof(newValue))))
                        {
                            tlsEntry->TpoffApplied++;
                        }
                    }
                }
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        g_TlsSetupDone = 0;
    }
    ExFreePoolWithTag(tcb, (ULONG)'slTx');
}

static void LxBuildStubs(const UCHAR *ImageData, ULONG ImageSize, const LX_ELF_LOAD *Load,
                         const LX_ELF_DYNAMIC_INFO *Info, PEPROCESS TargetProcess,
                         LX_SYMBOL_INFO *Symbols, LX_STUB_STATS *Stats, LX_GLOBAL_TABLE *Globals)
{
    ULONG64 stubAreaBase;

    RtlZeroMemory(Stats, sizeof(LX_STUB_STATS));

    if (ImageData == NULL || Load == NULL || Symbols == NULL || TargetProcess == NULL ||
        Load->MinVaddr == 0 || ImageSize == 0 || g_LastPicoHandle == 0)
    {
        return;
    }

    HANDLE stubSectionHandle = NULL;
    OBJECT_ATTRIBUTES stubAttributes;
    LARGE_INTEGER stubSectionSize;
    PVOID stubViewBase;
    SIZE_T stubViewSize;
    NTSTATUS stubMapStatus;

    stubAreaBase = (Load->MinVaddr + 0x100000ull) & ~0xFFFFFull;

    stubSectionSize.QuadPart = LX_STUB_AREA_SIZE;
    InitializeObjectAttributes(&stubAttributes, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);

    stubMapStatus = ZwCreateSection(&stubSectionHandle, SECTION_ALL_ACCESS, &stubAttributes, &stubSectionSize,
                                    PAGE_EXECUTE_READWRITE, SEC_COMMIT, NULL);

    Stats->LastStubStatus = stubMapStatus;
    Stats->StubAreaBase = stubAreaBase;

    if (!NT_SUCCESS(stubMapStatus))
    {
        return;
    }

    stubViewBase = (PVOID)(ULONG_PTR)stubAreaBase;
    stubViewSize = 0;

    stubMapStatus = ZwMapViewOfSection(stubSectionHandle, (HANDLE)g_LastPicoHandle, &stubViewBase, 0, 0,
                                       NULL, &stubViewSize, ViewUnmap, 0, PAGE_EXECUTE_READWRITE);

    ZwClose(stubSectionHandle);

    Stats->LastStubStatus = stubMapStatus;
    Stats->StubAreaBase = (ULONG64)(ULONG_PTR)stubViewBase;
    Stats->StubViewSize = (ULONG64)stubViewSize;

    if (!NT_SUCCESS(stubMapStatus))
    {
        return;
    }

    stubAreaBase = (ULONG64)(ULONG_PTR)stubViewBase;

    LxInstallBuiltins(TargetProcess, stubAreaBase + LX_BUILTIN_AREA_OFFSET, Globals, &g_BuiltinStats);

    {
        ULONG index;

        for (index = 0; index < Symbols->DumpedCount && index < LX_MAX_SYMBOLS; index++)
        {
            LX_SYMBOL_ENTRY *entry = &Symbols->Entries[index];
            ULONG syscallNumber;
            UCHAR stubCode[LX_STUB_SIZE];
            ULONG stubLength;
            ULONG64 stubAddress;
            NTSTATUS writeStatus;

            if (entry->Name[0] == 0)
            {
                continue;
            }

            Stats->StubCount++;

            syscallNumber = LxLookupSyscallForSymbol(entry->Name);

            if (syscallNumber == 0 && Globals != NULL)
            {
                ULONG hitLib = 0;
                ULONG64 crossAddress = LxGlobalTableLookup(Globals, entry->Name, &hitLib);

                if (crossAddress != 0)
                {
                    ULONG64 relocAddr = Load->MinVaddr + entry->RelocOffset;
                    NTSTATUS crossStatus;

                    crossStatus = LxWritePicoMemory(TargetProcess, relocAddr, &crossAddress,
                                                    sizeof(crossAddress));

                    Globals->CrossResolved++;

                    if (NT_SUCCESS(crossStatus))
                    {
                        Stats->StubFound++;
                        Stats->LastStubAddress = crossAddress;
                        Stats->LastStubSyscall = 0;
                        Stats->LastStubStatus = crossStatus;
                        entry->Resolved = 1;
                        entry->ResolvedAddress = crossAddress;
                        continue;
                    }

                    Stats->StubWriteFail++;
                    continue;
                }

                Globals->CrossMiss++;
            }

            if (syscallNumber == 0)
            {
                Stats->StubUnknown++;

                if (Stats->LastStubName[0] == 0)
                {
                    ULONG copyIndex;

                    for (copyIndex = 0; copyIndex + 1 < LX_MAX_SYMBOL_NAME && entry->Name[copyIndex] != 0;
                         copyIndex++)
                    {
                        Stats->LastStubName[copyIndex] = entry->Name[copyIndex];
                    }

                    Stats->LastStubName[LX_MAX_SYMBOL_NAME - 1] = 0;
                }

                continue;
            }

            RtlZeroMemory(stubCode, sizeof(stubCode));
            stubLength = LxBuildStubCode(syscallNumber, stubCode);

            stubAddress = stubAreaBase + (ULONG64)Stats->StubSlot * LX_STUB_SIZE;
            Stats->StubSlot++;
            Stats->StubFound++;

            writeStatus = LxWritePicoMemory(TargetProcess, stubAddress, stubCode, stubLength);

            Stats->LastStubStatus = writeStatus;

            if (!NT_SUCCESS(writeStatus))
            {
                Stats->StubWriteFail++;
                continue;
            }

            Stats->LastStubAddress = stubAddress;
            Stats->LastStubSyscall = syscallNumber;

            {
                ULONG64 relocAddr = Load->MinVaddr + entry->RelocOffset;
                ULONG64 stubValue = stubAddress;

                writeStatus = LxWritePicoMemory(TargetProcess, relocAddr, &stubValue, sizeof(stubValue));

                if (!NT_SUCCESS(writeStatus))
                {
                    Stats->StubWriteFail++;
                    continue;
                }

                entry->Resolved = 1;
                entry->ResolvedAddress = stubAddress;
            }
        }
    }
}

#define LX_BUILTIN_COUNT 72u

typedef struct _LX_BUILTIN_DEF
{
    const char *Name;
    const UCHAR *Code;
    ULONG Size;
} LX_BUILTIN_DEF;


static const UCHAR g_BuiltinMemcpy[] = {
    0x48, 0x89, 0xF8,
    0x48, 0x89, 0xD1,
    0xF3, 0xA4,
    0xC3
};

static const UCHAR g_BuiltinMemset[] = {
    0x48, 0x89, 0xF8,
    0x48, 0x85, 0xD2,
    0x74, 0x0E,
    0x88, 0xF0,
    0x48, 0x89, 0xD1,
    0xF3, 0xAA,
    0xC3
};

static const UCHAR g_BuiltinStrlen[] = {
    0x31, 0xC0,
    0x80, 0x3C, 0x07, 0x00,
    0x74, 0x05,
    0x48, 0xFF, 0xC0,
    0xEB, 0xF6,
    0xC3
};

static const UCHAR g_BuiltinStrcmp[] = {
    0x31, 0xC9,
    0x0F, 0xB6, 0x04, 0x0F,
    0x0F, 0xB6, 0x14, 0x0E,
    0x29, 0xD0,
    0x75, 0x09,
    0x85, 0xD2,
    0x74, 0x05,
    0x48, 0xFF, 0xC1,
    0xEB, 0xEB,
    0xC3
};

static const UCHAR g_BuiltinStrcpy[] = {
    0x31, 0xC9,
    0x8A, 0x04, 0x0E,
    0x88, 0x04, 0x0F,
    0x84, 0xC0,
    0x74, 0x05,
    0x48, 0xFF, 0xC1,
    0xEB, 0xF1,
    0x48, 0x89, 0xF8,
    0xC3
};

static const UCHAR g_BuiltinMemcmp[] = {
    0x31, 0xC9,
    0x48, 0x39, 0xD1,
    0x73, 0x14,
    0x0F, 0xB6, 0x04, 0x0F,
    0x44, 0x0F, 0xB6, 0x04, 0x0E,
    0x44, 0x29, 0xC0,
    0x75, 0x06,
    0x48, 0xFF, 0xC1,
    0xEB, 0xE8,
    0xC3
};

static const UCHAR g_BuiltinMemmove[] = {
    0x48, 0x89, 0xF8,
    0x48, 0x89, 0xD1,
    0x48, 0x39, 0xF7,
    0x76, 0x07,
    0x48, 0x01, 0xD6,
    0x48, 0x01, 0xD7,
    0xFD,
    0xF3, 0xA4,
    0xFC,
    0xC3
};

static const UCHAR g_BuiltinStrncmp[] = {
    0x31, 0xC9,
    0x48, 0x39, 0xD1,
    0x73, 0x18,
    0x0F, 0xB6, 0x04, 0x0F,
    0x44, 0x0F, 0xB6, 0x04, 0x0E,
    0x44, 0x29, 0xC0,
    0x75, 0x0A,
    0x45, 0x85, 0xC0,
    0x74, 0x05,
    0x48, 0xFF, 0xC1,
    0xEB, 0xE3,
    0xC3
};

static const UCHAR g_BuiltinPrintf[] = {
    0x55, 0x48, 0x89, 0xE5, 0x53, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41,
    0x57, 0x48, 0x81, 0xEC, 0x90, 0x05, 0x00, 0x00, 0xF2, 0x0F, 0x11, 0x85,
    0xC0, 0xFE, 0xFF, 0xFF, 0xF2, 0x0F, 0x11, 0x8D, 0xC8, 0xFE, 0xFF, 0xFF,
    0xF2, 0x0F, 0x11, 0x95, 0xD0, 0xFE, 0xFF, 0xFF, 0xF2, 0x0F, 0x11, 0x9D,
    0xD8, 0xFE, 0xFF, 0xFF, 0xF2, 0x0F, 0x11, 0xA5, 0xE0, 0xFE, 0xFF, 0xFF,
    0xF2, 0x0F, 0x11, 0xAD, 0xE8, 0xFE, 0xFF, 0xFF, 0xF2, 0x0F, 0x11, 0xB5,
    0xF0, 0xFE, 0xFF, 0xFF, 0xF2, 0x0F, 0x11, 0xBD, 0xF8, 0xFE, 0xFF, 0xFF,
    0x48, 0xC7, 0x85, 0x48, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x48,
    0x89, 0x75, 0x98, 0x48, 0x89, 0x55, 0xA0, 0x48, 0x89, 0x4D, 0xA8, 0x4C,
    0x89, 0x45, 0xB0, 0x4C, 0x89, 0x4D, 0xB8, 0x4C, 0x8D, 0xBD, 0x88, 0xFA,
    0xFF, 0xFF, 0x49, 0x89, 0xFC, 0x4D, 0x31, 0xED, 0x4D, 0x31, 0xF6, 0x41,
    0x0F, 0xB6, 0x04, 0x24, 0x84, 0xC0, 0x0F, 0x84, 0x8B, 0x02, 0x00, 0x00,
    0x3C, 0x25, 0x74, 0x0C, 0x88, 0xC2, 0xE8, 0xB0, 0x02, 0x00, 0x00, 0x49,
    0xFF, 0xC4, 0xEB, 0xE3, 0x49, 0xFF, 0xC4, 0x4D, 0x31, 0xD2, 0x41, 0xB3,
    0x20, 0x48, 0xC7, 0x85, 0x38, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
    0x48, 0xC7, 0x85, 0x30, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x48,
    0xC7, 0x85, 0x40, 0xFF, 0xFF, 0xFF, 0x06, 0x00, 0x00, 0x00, 0x41, 0x0F,
    0xB6, 0x04, 0x24, 0x3C, 0x2D, 0x74, 0x06, 0x3C, 0x2B, 0x74, 0x12, 0xEB,
    0x20, 0x48, 0xC7, 0x85, 0x38, 0xFF, 0xFF, 0xFF, 0x01, 0x00, 0x00, 0x00,
    0x49, 0xFF, 0xC4, 0xEB, 0xE1, 0x48, 0xC7, 0x85, 0x30, 0xFF, 0xFF, 0xFF,
    0x01, 0x00, 0x00, 0x00, 0x49, 0xFF, 0xC4, 0xEB, 0xD1, 0x41, 0x0F, 0xB6,
    0x04, 0x24, 0x3C, 0x30, 0x75, 0x16, 0x41, 0x0F, 0xB6, 0x4C, 0x24, 0x01,
    0x80, 0xF9, 0x30, 0x72, 0x0B, 0x80, 0xF9, 0x39, 0x77, 0x06, 0x41, 0xB3,
    0x30, 0x49, 0xFF, 0xC4, 0x41, 0x0F, 0xB6, 0x04, 0x24, 0x3C, 0x30, 0x72,
    0x17, 0x3C, 0x39, 0x77, 0x13, 0x4F, 0x8D, 0x14, 0x92, 0x4F, 0x8D, 0x14,
    0x12, 0x83, 0xE8, 0x30, 0x49, 0x01, 0xC2, 0x49, 0xFF, 0xC4, 0xEB, 0xE0,
    0x3C, 0x2E, 0x75, 0x2C, 0x31, 0xC9, 0x49, 0xFF, 0xC4, 0x41, 0x0F, 0xB6,
    0x04, 0x24, 0x3C, 0x30, 0x72, 0x17, 0x3C, 0x39, 0x77, 0x13, 0x48, 0x8D,
    0x0C, 0x89, 0x48, 0x8D, 0x0C, 0x09, 0x83, 0xE8, 0x30, 0x48, 0x01, 0xC1,
    0x49, 0xFF, 0xC4, 0xEB, 0xE0, 0x48, 0x89, 0x8D, 0x40, 0xFF, 0xFF, 0xFF,
    0x41, 0x0F, 0xB6, 0x04, 0x24, 0x3C, 0x6C, 0x75, 0x05, 0x49, 0xFF, 0xC4,
    0xEB, 0xF2, 0x84, 0xC0, 0x74, 0x65, 0x3C, 0x25, 0x74, 0x6D, 0x3C, 0x64,
    0x0F, 0x84, 0xA2, 0x00, 0x00, 0x00, 0x3C, 0x75, 0x0F, 0x84, 0xAF, 0x00,
    0x00, 0x00, 0x3C, 0x78, 0x0F, 0x84, 0xBC, 0x00, 0x00, 0x00, 0x3C, 0x58,
    0x0F, 0x84, 0xC9, 0x00, 0x00, 0x00, 0x3C, 0x70, 0x0F, 0x84, 0xD6, 0x00,
    0x00, 0x00, 0x3C, 0x73, 0x0F, 0x84, 0xFB, 0x00, 0x00, 0x00, 0x3C, 0x63,
    0x0F, 0x84, 0x51, 0x01, 0x00, 0x00, 0x3C, 0x66, 0x74, 0x57, 0x3C, 0x46,
    0x74, 0x53, 0x3C, 0x65, 0x74, 0x38, 0x3C, 0x45, 0x74, 0x34, 0xB2, 0x25,
    0xE8, 0x7E, 0x01, 0x00, 0x00, 0x41, 0x0F, 0xB6, 0x14, 0x24, 0xE8, 0x74,
    0x01, 0x00, 0x00, 0x49, 0xFF, 0xC4, 0xE9, 0xA4, 0xFE, 0xFF, 0xFF, 0xB2,
    0x25, 0xE8, 0x65, 0x01, 0x00, 0x00, 0xE9, 0x30, 0x01, 0x00, 0x00, 0xB2,
    0x25, 0xE8, 0x59, 0x01, 0x00, 0x00, 0x49, 0xFF, 0xC4, 0xE9, 0x89, 0xFE,
    0xFF, 0xFF, 0xE8, 0xEC, 0x02, 0x00, 0x00, 0x66, 0x48, 0x0F, 0x6E, 0xC0,
    0xE8, 0x4A, 0x01, 0x00, 0x00, 0x49, 0xFF, 0xC4, 0xE9, 0x72, 0xFE, 0xFF,
    0xFF, 0xE8, 0xD5, 0x02, 0x00, 0x00, 0x66, 0x48, 0x0F, 0x6E, 0xC0, 0xE8,
    0xF2, 0x02, 0x00, 0x00, 0x49, 0xFF, 0xC4, 0xE9, 0x5B, 0xFE, 0xFF, 0xFF,
    0xE8, 0x9F, 0x02, 0x00, 0x00, 0x48, 0x89, 0xC7, 0xE8, 0xB1, 0x03, 0x00,
    0x00, 0x49, 0xFF, 0xC4, 0xE9, 0x46, 0xFE, 0xFF, 0xFF, 0xE8, 0x8A, 0x02,
    0x00, 0x00, 0x48, 0x89, 0xC7, 0xE8, 0xC8, 0x03, 0x00, 0x00, 0x49, 0xFF,
    0xC4, 0xE9, 0x31, 0xFE, 0xFF, 0xFF, 0xE8, 0x75, 0x02, 0x00, 0x00, 0x48,
    0x89, 0xC7, 0xE8, 0xCF, 0x03, 0x00, 0x00, 0x49, 0xFF, 0xC4, 0xE9, 0x1C,
    0xFE, 0xFF, 0xFF, 0xE8, 0x60, 0x02, 0x00, 0x00, 0x48, 0x89, 0xC7, 0xE8,
    0xC9, 0x03, 0x00, 0x00, 0x49, 0xFF, 0xC4, 0xE9, 0x07, 0xFE, 0xFF, 0xFF,
    0xE8, 0x4B, 0x02, 0x00, 0x00, 0x48, 0x89, 0xC7, 0x49, 0x83, 0xFA, 0x02,
    0x72, 0x04, 0x49, 0x83, 0xEA, 0x02, 0xB2, 0x30, 0xE8, 0xB6, 0x00, 0x00,
    0x00, 0xB2, 0x78, 0xE8, 0xAF, 0x00, 0x00, 0x00, 0xE8, 0x8D, 0x03, 0x00,
    0x00, 0x49, 0xFF, 0xC4, 0xE9, 0xDA, 0xFD, 0xFF, 0xFF, 0xE8, 0x1E, 0x02,
    0x00, 0x00, 0x48, 0x89, 0xC3, 0x48, 0x31, 0xC9, 0x80, 0x3C, 0x0B, 0x00,
    0x74, 0x05, 0x48, 0xFF, 0xC1, 0xEB, 0xF5, 0x4D, 0x89, 0xD1, 0x49, 0x29,
    0xC9, 0x7E, 0x16, 0x48, 0x83, 0xBD, 0x38, 0xFF, 0xFF, 0xFF, 0x00, 0x75,
    0x0C, 0xB2, 0x20, 0xE8, 0x73, 0x00, 0x00, 0x00, 0x49, 0xFF, 0xC9, 0x75,
    0xF4, 0x0F, 0xB6, 0x13, 0x84, 0xD2, 0x74, 0x0A, 0xE8, 0x62, 0x00, 0x00,
    0x00, 0x48, 0xFF, 0xC3, 0xEB, 0xEF, 0x4D, 0x85, 0xC9, 0x7E, 0x0C, 0xB2,
    0x20, 0xE8, 0x51, 0x00, 0x00, 0x00, 0x49, 0xFF, 0xC9, 0x75, 0xF4, 0x49,
    0xFF, 0xC4, 0xE9, 0x7C, 0xFD, 0xFF, 0xFF, 0xE8, 0xC0, 0x01, 0x00, 0x00,
    0x88, 0xC2, 0xE8, 0x38, 0x00, 0x00, 0x00, 0x49, 0xFF, 0xC4, 0xE9, 0x68,
    0xFD, 0xFF, 0xFF, 0x43, 0xC6, 0x04, 0x37, 0x00, 0x4C, 0x89, 0xF2, 0x48,
    0xC7, 0xC7, 0x01, 0x00, 0x00, 0x00, 0x4C, 0x89, 0xFE, 0x48, 0xC7, 0xC0,
    0x01, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x4C, 0x89, 0xF0, 0x48, 0x81, 0xC4,
    0x90, 0x05, 0x00, 0x00, 0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C,
    0x5B, 0x5D, 0xC3, 0x43, 0x88, 0x14, 0x37, 0x49, 0xFF, 0xC6, 0xC3, 0x66,
    0x48, 0x0F, 0x7E, 0xC0, 0x48, 0x85, 0xC0, 0x79, 0x11, 0xB2, 0x2D, 0xE8,
    0xE7, 0xFF, 0xFF, 0xFF, 0x48, 0x0F, 0xBA, 0xF0, 0x3F, 0x66, 0x48, 0x0F,
    0x6E, 0xC0, 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x24, 0x40,
    0x66, 0x48, 0x0F, 0x6E, 0xD0, 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0xF0, 0x3F, 0x66, 0x48, 0x0F, 0x6E, 0xE8, 0x48, 0xC7, 0x85, 0x20,
    0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x66, 0x48, 0x0F, 0x7E, 0xC0,
    0x48, 0x85, 0xC0, 0x74, 0x28, 0x66, 0x0F, 0x2F, 0xC2, 0x73, 0x08, 0x66,
    0x0F, 0x2F, 0xC5, 0x72, 0x0F, 0xEB, 0x1A, 0xF2, 0x0F, 0x5E, 0xC2, 0x48,
    0xFF, 0x85, 0x20, 0xFF, 0xFF, 0xFF, 0xEB, 0xE5, 0xF2, 0x0F, 0x59, 0xC2,
    0x48, 0xFF, 0x8D, 0x20, 0xFF, 0xFF, 0xFF, 0xEB, 0xD8, 0xF2, 0x48, 0x0F,
    0x2C, 0xC0, 0x48, 0x89, 0xC7, 0xE8, 0x3C, 0x02, 0x00, 0x00, 0xB2, 0x2E,
    0xE8, 0x6E, 0xFF, 0xFF, 0xFF, 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x24, 0x40, 0x66, 0x48, 0x0F, 0x6E, 0xD0, 0x48, 0x8B, 0x8D, 0x40,
    0xFF, 0xFF, 0xFF, 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0,
    0x3F, 0x66, 0x48, 0x0F, 0x6E, 0xD8, 0x48, 0x85, 0xC9, 0x74, 0x09, 0xF2,
    0x0F, 0x59, 0xDA, 0x48, 0xFF, 0xC9, 0xEB, 0xF2, 0x48, 0xB8, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xE0, 0x3F, 0x66, 0x48, 0x0F, 0x6E, 0xE0, 0xF2,
    0x0F, 0x5E, 0xE3, 0xF2, 0x0F, 0x58, 0xC4, 0xF2, 0x48, 0x0F, 0x2C, 0xC0,
    0xF2, 0x48, 0x0F, 0x2A, 0xC8, 0xF2, 0x0F, 0x5C, 0xC1, 0xF2, 0x0F, 0x59,
    0xC3, 0xF2, 0x48, 0x0F, 0x2C, 0xC0, 0x49, 0x89, 0xC0, 0x48, 0x8B, 0x8D,
    0x40, 0xFF, 0xFF, 0xFF, 0x48, 0x85, 0xC9, 0x74, 0x2D, 0x4C, 0x89, 0xC0,
    0x31, 0xD2, 0x49, 0xC7, 0xC2, 0x0A, 0x00, 0x00, 0x00, 0x49, 0xF7, 0xF2,
    0x49, 0x89, 0xC0, 0x83, 0xC2, 0x30, 0x52, 0x48, 0xFF, 0xC9, 0x75, 0xE5,
    0x48, 0x8B, 0x8D, 0x40, 0xFF, 0xFF, 0xFF, 0x5A, 0xE8, 0xD6, 0xFE, 0xFF,
    0xFF, 0x48, 0xFF, 0xC9, 0x75, 0xF5, 0xB2, 0x65, 0xE8, 0xCA, 0xFE, 0xFF,
    0xFF, 0xB2, 0x2B, 0x48, 0x8B, 0x85, 0x20, 0xFF, 0xFF, 0xFF, 0x48, 0x85,
    0xC0, 0x79, 0x0C, 0x48, 0xF7, 0xD8, 0x48, 0x89, 0x85, 0x20, 0xFF, 0xFF,
    0xFF, 0xB2, 0x2D, 0xE8, 0xAB, 0xFE, 0xFF, 0xFF, 0x48, 0x8B, 0x85, 0x20,
    0xFF, 0xFF, 0xFF, 0x31, 0xD2, 0x49, 0xC7, 0xC2, 0x0A, 0x00, 0x00, 0x00,
    0x49, 0xF7, 0xF2, 0x49, 0x89, 0xD0, 0x04, 0x30, 0x88, 0xC2, 0xE8, 0x8C,
    0xFE, 0xFF, 0xFF, 0x4C, 0x89, 0xC0, 0x04, 0x30, 0x88, 0xC2, 0xE8, 0x80,
    0xFE, 0xFF, 0xFF, 0xC3, 0x49, 0x83, 0xFD, 0x05, 0x73, 0x09, 0x4A, 0x8B,
    0x44, 0xED, 0x98, 0x49, 0xFF, 0xC5, 0xC3, 0x4C, 0x89, 0xE8, 0x48, 0x83,
    0xE8, 0x05, 0x48, 0x8B, 0x44, 0xC5, 0x10, 0x49, 0xFF, 0xC5, 0xC3, 0x48,
    0x8B, 0x8D, 0x48, 0xFF, 0xFF, 0xFF, 0x48, 0xC7, 0xC0, 0x00, 0x00, 0x00,
    0x00, 0x48, 0x83, 0xF9, 0x08, 0x73, 0x08, 0x48, 0x8B, 0x84, 0xCD, 0xC0,
    0xFE, 0xFF, 0xFF, 0x48, 0xFF, 0xC1, 0x48, 0x89, 0x8D, 0x48, 0xFF, 0xFF,
    0xFF, 0xC3, 0x66, 0x48, 0x0F, 0x7E, 0xC0, 0x48, 0x85, 0xC0, 0x79, 0x11,
    0xB2, 0x2D, 0xE8, 0x28, 0xFE, 0xFF, 0xFF, 0x48, 0x0F, 0xBA, 0xF0, 0x3F,
    0x66, 0x48, 0x0F, 0x6E, 0xC0, 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x24, 0x40, 0x66, 0x48, 0x0F, 0x6E, 0xD0, 0x48, 0x8B, 0x8D, 0x40,
    0xFF, 0xFF, 0xFF, 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0,
    0x3F, 0x66, 0x48, 0x0F, 0x6E, 0xD8, 0x48, 0x85, 0xC9, 0x74, 0x09, 0xF2,
    0x0F, 0x59, 0xDA, 0x48, 0xFF, 0xC9, 0xEB, 0xF2, 0x48, 0xB8, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xE0, 0x3F, 0x66, 0x48, 0x0F, 0x6E, 0xE0, 0xF2,
    0x0F, 0x5E, 0xE3, 0xF2, 0x0F, 0x58, 0xC4, 0xF2, 0x48, 0x0F, 0x2C, 0xC0,
    0x48, 0x89, 0xC7, 0xE8, 0x8E, 0x00, 0x00, 0x00, 0xF2, 0x48, 0x0F, 0x2C,
    0xC0, 0xF2, 0x48, 0x0F, 0x2A, 0xC8, 0xF2, 0x0F, 0x5C, 0xC1, 0xF2, 0x0F,
    0x59, 0xC3, 0xF2, 0x48, 0x0F, 0x2C, 0xC0, 0x49, 0x89, 0xC0, 0x48, 0x8B,
    0x8D, 0x40, 0xFF, 0xFF, 0xFF, 0x48, 0x85, 0xC9, 0x74, 0x3B, 0xB2, 0x2E,
    0xE8, 0x9A, 0xFD, 0xFF, 0xFF, 0x48, 0x8B, 0x8D, 0x40, 0xFF, 0xFF, 0xFF,
    0x4C, 0x89, 0xC0, 0x31, 0xD2, 0x49, 0xC7, 0xC2, 0x0A, 0x00, 0x00, 0x00,
    0x49, 0xF7, 0xF2, 0x49, 0x89, 0xC0, 0x83, 0xC2, 0x30, 0x52, 0x48, 0xFF,
    0xC9, 0x75, 0xE5, 0x48, 0x8B, 0x8D, 0x40, 0xFF, 0xFF, 0xFF, 0x5A, 0xE8,
    0x6B, 0xFD, 0xFF, 0xFF, 0x48, 0xFF, 0xC9, 0x75, 0xF5, 0xC3, 0x45, 0x31,
    0xC9, 0x48, 0x85, 0xFF, 0x79, 0x0B, 0x41, 0xB9, 0x2D, 0x00, 0x00, 0x00,
    0x48, 0xF7, 0xDF, 0xEB, 0x10, 0x48, 0x83, 0xBD, 0x30, 0xFF, 0xFF, 0xFF,
    0x00, 0x74, 0x06, 0x41, 0xB9, 0x2B, 0x00, 0x00, 0x00, 0xB9, 0x0A, 0x00,
    0x00, 0x00, 0x31, 0xF6, 0xEB, 0x3A, 0x45, 0x31, 0xC9, 0x48, 0x83, 0xBD,
    0x30, 0xFF, 0xFF, 0xFF, 0x00, 0x74, 0x06, 0x41, 0xB9, 0x2B, 0x00, 0x00,
    0x00, 0xB9, 0x0A, 0x00, 0x00, 0x00, 0x31, 0xF6, 0xEB, 0x1E, 0x45, 0x31,
    0xC9, 0xB9, 0x10, 0x00, 0x00, 0x00, 0xBE, 0x57, 0x00, 0x00, 0x00, 0xEB,
    0x0F, 0x45, 0x31, 0xC9, 0xB9, 0x10, 0x00, 0x00, 0x00, 0xBE, 0x37, 0x00,
    0x00, 0x00, 0xEB, 0x00, 0x48, 0x8D, 0x9D, 0x60, 0xFF, 0xFF, 0xFF, 0x49,
    0x89, 0xD8, 0x48, 0x89, 0xF8, 0x31, 0xD2, 0x48, 0xF7, 0xF1, 0x80, 0xFA,
    0x0A, 0x72, 0x05, 0x40, 0x00, 0xF2, 0xEB, 0x03, 0x80, 0xC2, 0x30, 0x48,
    0xFF, 0xCB, 0x88, 0x13, 0x48, 0x85, 0xC0, 0x75, 0xE4, 0x4C, 0x89, 0xC0,
    0x48, 0x29, 0xD8, 0x45, 0x84, 0xC9, 0x74, 0x03, 0x48, 0xFF, 0xC0, 0x49,
    0x29, 0xC2, 0x4D, 0x85, 0xD2, 0x7E, 0x56, 0x48, 0x83, 0xBD, 0x38, 0xFF,
    0xFF, 0xFF, 0x00, 0x75, 0x0F, 0x41, 0x80, 0xFB, 0x30, 0x74, 0x30, 0xB2,
    0x20, 0xE8, 0x5E, 0x00, 0x00, 0x00, 0xEB, 0x3D, 0x45, 0x84, 0xC9, 0x74,
    0x08, 0x44, 0x88, 0xCA, 0xE8, 0x9A, 0xFC, 0xFF, 0xFF, 0x4C, 0x39, 0xC3,
    0x73, 0x0C, 0x8A, 0x13, 0xE8, 0x8E, 0xFC, 0xFF, 0xFF, 0x48, 0xFF, 0xC3,
    0xEB, 0xEF, 0xB2, 0x20, 0xE8, 0x37, 0x00, 0x00, 0x00, 0xEB, 0x34, 0x45,
    0x84, 0xC9, 0x74, 0x08, 0x44, 0x88, 0xCA, 0xE8, 0x73, 0xFC, 0xFF, 0xFF,
    0xB2, 0x30, 0xE8, 0x21, 0x00, 0x00, 0x00, 0xEB, 0x0D, 0x45, 0x84, 0xC9,
    0x74, 0x08, 0x44, 0x88, 0xCA, 0xE8, 0x5D, 0xFC, 0xFF, 0xFF, 0x4C, 0x39,
    0xC3, 0x73, 0x0C, 0x8A, 0x13, 0xE8, 0x51, 0xFC, 0xFF, 0xFF, 0x48, 0xFF,
    0xC3, 0xEB, 0xEF, 0xC3, 0xE8, 0x46, 0xFC, 0xFF, 0xFF, 0x49, 0xFF, 0xCA,
    0x75, 0xF6, 0xC3,
};

static const UCHAR g_BuiltinSnprintf[] = {
    0x55, 0x48, 0x89, 0xE5, 0x53, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41,
    0x57, 0x48, 0x81, 0xEC, 0x20, 0x01, 0x00, 0x00, 0xF2, 0x0F, 0x11, 0x85,
    0xC0, 0xFE, 0xFF, 0xFF, 0xF2, 0x0F, 0x11, 0x8D, 0xC8, 0xFE, 0xFF, 0xFF,
    0xF2, 0x0F, 0x11, 0x95, 0xD0, 0xFE, 0xFF, 0xFF, 0xF2, 0x0F, 0x11, 0x9D,
    0xD8, 0xFE, 0xFF, 0xFF, 0xF2, 0x0F, 0x11, 0xA5, 0xE0, 0xFE, 0xFF, 0xFF,
    0xF2, 0x0F, 0x11, 0xAD, 0xE8, 0xFE, 0xFF, 0xFF, 0xF2, 0x0F, 0x11, 0xB5,
    0xF0, 0xFE, 0xFF, 0xFF, 0xF2, 0x0F, 0x11, 0xBD, 0xF8, 0xFE, 0xFF, 0xFF,
    0x48, 0xC7, 0x85, 0x48, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x48,
    0x89, 0x4D, 0xB8, 0x4C, 0x89, 0x45, 0xC0, 0x4C, 0x89, 0x4D, 0xC8, 0x49,
    0x89, 0xFF, 0x48, 0x89, 0x75, 0x98, 0x49, 0x89, 0xD4, 0x4D, 0x31, 0xED,
    0x4D, 0x31, 0xF6, 0x48, 0x89, 0xF0, 0x48, 0x85, 0xC0, 0x74, 0x03, 0x48,
    0xFF, 0xC8, 0x48, 0x89, 0x45, 0xA0, 0x41, 0x0F, 0xB6, 0x04, 0x24, 0x84,
    0xC0, 0x0F, 0x84, 0x8B, 0x02, 0x00, 0x00, 0x3C, 0x25, 0x74, 0x0C, 0x88,
    0xC2, 0xE8, 0xAF, 0x02, 0x00, 0x00, 0x49, 0xFF, 0xC4, 0xEB, 0xE3, 0x49,
    0xFF, 0xC4, 0x4D, 0x31, 0xD2, 0x41, 0xB3, 0x20, 0x48, 0xC7, 0x85, 0x38,
    0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x48, 0xC7, 0x85, 0x30, 0xFF,
    0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x48, 0xC7, 0x85, 0x40, 0xFF, 0xFF,
    0xFF, 0x06, 0x00, 0x00, 0x00, 0x41, 0x0F, 0xB6, 0x04, 0x24, 0x3C, 0x2D,
    0x74, 0x06, 0x3C, 0x2B, 0x74, 0x12, 0xEB, 0x20, 0x48, 0xC7, 0x85, 0x38,
    0xFF, 0xFF, 0xFF, 0x01, 0x00, 0x00, 0x00, 0x49, 0xFF, 0xC4, 0xEB, 0xE1,
    0x48, 0xC7, 0x85, 0x30, 0xFF, 0xFF, 0xFF, 0x01, 0x00, 0x00, 0x00, 0x49,
    0xFF, 0xC4, 0xEB, 0xD1, 0x41, 0x0F, 0xB6, 0x04, 0x24, 0x3C, 0x30, 0x75,
    0x16, 0x41, 0x0F, 0xB6, 0x4C, 0x24, 0x01, 0x80, 0xF9, 0x30, 0x72, 0x0B,
    0x80, 0xF9, 0x39, 0x77, 0x06, 0x41, 0xB3, 0x30, 0x49, 0xFF, 0xC4, 0x41,
    0x0F, 0xB6, 0x04, 0x24, 0x3C, 0x30, 0x72, 0x17, 0x3C, 0x39, 0x77, 0x13,
    0x4F, 0x8D, 0x14, 0x92, 0x4F, 0x8D, 0x14, 0x12, 0x83, 0xE8, 0x30, 0x49,
    0x01, 0xC2, 0x49, 0xFF, 0xC4, 0xEB, 0xE0, 0x3C, 0x2E, 0x75, 0x2C, 0x31,
    0xC9, 0x49, 0xFF, 0xC4, 0x41, 0x0F, 0xB6, 0x04, 0x24, 0x3C, 0x30, 0x72,
    0x17, 0x3C, 0x39, 0x77, 0x13, 0x48, 0x8D, 0x0C, 0x89, 0x48, 0x8D, 0x0C,
    0x09, 0x83, 0xE8, 0x30, 0x48, 0x01, 0xC1, 0x49, 0xFF, 0xC4, 0xEB, 0xE0,
    0x48, 0x89, 0x8D, 0x40, 0xFF, 0xFF, 0xFF, 0x41, 0x0F, 0xB6, 0x04, 0x24,
    0x3C, 0x6C, 0x75, 0x05, 0x49, 0xFF, 0xC4, 0xEB, 0xF2, 0x84, 0xC0, 0x74,
    0x65, 0x3C, 0x25, 0x74, 0x6D, 0x3C, 0x64, 0x0F, 0x84, 0xA2, 0x00, 0x00,
    0x00, 0x3C, 0x75, 0x0F, 0x84, 0xAF, 0x00, 0x00, 0x00, 0x3C, 0x78, 0x0F,
    0x84, 0xBC, 0x00, 0x00, 0x00, 0x3C, 0x58, 0x0F, 0x84, 0xC9, 0x00, 0x00,
    0x00, 0x3C, 0x70, 0x0F, 0x84, 0xD6, 0x00, 0x00, 0x00, 0x3C, 0x73, 0x0F,
    0x84, 0xFB, 0x00, 0x00, 0x00, 0x3C, 0x63, 0x0F, 0x84, 0x51, 0x01, 0x00,
    0x00, 0x3C, 0x66, 0x74, 0x57, 0x3C, 0x46, 0x74, 0x53, 0x3C, 0x65, 0x74,
    0x38, 0x3C, 0x45, 0x74, 0x34, 0xB2, 0x25, 0xE8, 0x7D, 0x01, 0x00, 0x00,
    0x41, 0x0F, 0xB6, 0x14, 0x24, 0xE8, 0x73, 0x01, 0x00, 0x00, 0x49, 0xFF,
    0xC4, 0xE9, 0xA4, 0xFE, 0xFF, 0xFF, 0xB2, 0x25, 0xE8, 0x64, 0x01, 0x00,
    0x00, 0xE9, 0x30, 0x01, 0x00, 0x00, 0xB2, 0x25, 0xE8, 0x58, 0x01, 0x00,
    0x00, 0x49, 0xFF, 0xC4, 0xE9, 0x89, 0xFE, 0xFF, 0xFF, 0xE8, 0xF1, 0x02,
    0x00, 0x00, 0x66, 0x48, 0x0F, 0x6E, 0xC0, 0xE8, 0x4F, 0x01, 0x00, 0x00,
    0x49, 0xFF, 0xC4, 0xE9, 0x72, 0xFE, 0xFF, 0xFF, 0xE8, 0xDA, 0x02, 0x00,
    0x00, 0x66, 0x48, 0x0F, 0x6E, 0xC0, 0xE8, 0xF7, 0x02, 0x00, 0x00, 0x49,
    0xFF, 0xC4, 0xE9, 0x5B, 0xFE, 0xFF, 0xFF, 0xE8, 0xA4, 0x02, 0x00, 0x00,
    0x48, 0x89, 0xC7, 0xE8, 0xB6, 0x03, 0x00, 0x00, 0x49, 0xFF, 0xC4, 0xE9,
    0x46, 0xFE, 0xFF, 0xFF, 0xE8, 0x8F, 0x02, 0x00, 0x00, 0x48, 0x89, 0xC7,
    0xE8, 0xCD, 0x03, 0x00, 0x00, 0x49, 0xFF, 0xC4, 0xE9, 0x31, 0xFE, 0xFF,
    0xFF, 0xE8, 0x7A, 0x02, 0x00, 0x00, 0x48, 0x89, 0xC7, 0xE8, 0xD4, 0x03,
    0x00, 0x00, 0x49, 0xFF, 0xC4, 0xE9, 0x1C, 0xFE, 0xFF, 0xFF, 0xE8, 0x65,
    0x02, 0x00, 0x00, 0x48, 0x89, 0xC7, 0xE8, 0xCE, 0x03, 0x00, 0x00, 0x49,
    0xFF, 0xC4, 0xE9, 0x07, 0xFE, 0xFF, 0xFF, 0xE8, 0x50, 0x02, 0x00, 0x00,
    0x48, 0x89, 0xC7, 0x49, 0x83, 0xFA, 0x02, 0x72, 0x04, 0x49, 0x83, 0xEA,
    0x02, 0xB2, 0x30, 0xE8, 0xB5, 0x00, 0x00, 0x00, 0xB2, 0x78, 0xE8, 0xAE,
    0x00, 0x00, 0x00, 0xE8, 0x92, 0x03, 0x00, 0x00, 0x49, 0xFF, 0xC4, 0xE9,
    0xDA, 0xFD, 0xFF, 0xFF, 0xE8, 0x23, 0x02, 0x00, 0x00, 0x48, 0x89, 0xC3,
    0x48, 0x31, 0xC9, 0x80, 0x3C, 0x0B, 0x00, 0x74, 0x05, 0x48, 0xFF, 0xC1,
    0xEB, 0xF5, 0x4D, 0x89, 0xD1, 0x49, 0x29, 0xC9, 0x7E, 0x16, 0x48, 0x83,
    0xBD, 0x38, 0xFF, 0xFF, 0xFF, 0x00, 0x75, 0x0C, 0xB2, 0x20, 0xE8, 0x72,
    0x00, 0x00, 0x00, 0x49, 0xFF, 0xC9, 0x75, 0xF4, 0x0F, 0xB6, 0x13, 0x84,
    0xD2, 0x74, 0x0A, 0xE8, 0x61, 0x00, 0x00, 0x00, 0x48, 0xFF, 0xC3, 0xEB,
    0xEF, 0x4D, 0x85, 0xC9, 0x7E, 0x0C, 0xB2, 0x20, 0xE8, 0x50, 0x00, 0x00,
    0x00, 0x49, 0xFF, 0xC9, 0x75, 0xF4, 0x49, 0xFF, 0xC4, 0xE9, 0x7C, 0xFD,
    0xFF, 0xFF, 0xE8, 0xC5, 0x01, 0x00, 0x00, 0x88, 0xC2, 0xE8, 0x37, 0x00,
    0x00, 0x00, 0x49, 0xFF, 0xC4, 0xE9, 0x68, 0xFD, 0xFF, 0xFF, 0x48, 0x8B,
    0x45, 0xA0, 0x49, 0x39, 0xC6, 0x73, 0x03, 0x4C, 0x89, 0xF0, 0x48, 0x8B,
    0x55, 0x98, 0x48, 0x85, 0xD2, 0x74, 0x05, 0x41, 0xC6, 0x04, 0x07, 0x00,
    0x4C, 0x89, 0xF0, 0x48, 0x81, 0xC4, 0x20, 0x01, 0x00, 0x00, 0x41, 0x5F,
    0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x5B, 0x5D, 0xC3, 0x4C, 0x3B, 0x75,
    0xA0, 0x73, 0x04, 0x43, 0x88, 0x14, 0x37, 0x49, 0xFF, 0xC6, 0xC3, 0x66,
    0x48, 0x0F, 0x7E, 0xC0, 0x48, 0x85, 0xC0, 0x79, 0x11, 0xB2, 0x2D, 0xE8,
    0xE1, 0xFF, 0xFF, 0xFF, 0x48, 0x0F, 0xBA, 0xF0, 0x3F, 0x66, 0x48, 0x0F,
    0x6E, 0xC0, 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x24, 0x40,
    0x66, 0x48, 0x0F, 0x6E, 0xD0, 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0xF0, 0x3F, 0x66, 0x48, 0x0F, 0x6E, 0xE8, 0x48, 0xC7, 0x85, 0x20,
    0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x66, 0x48, 0x0F, 0x7E, 0xC0,
    0x48, 0x85, 0xC0, 0x74, 0x28, 0x66, 0x0F, 0x2F, 0xC2, 0x73, 0x08, 0x66,
    0x0F, 0x2F, 0xC5, 0x72, 0x0F, 0xEB, 0x1A, 0xF2, 0x0F, 0x5E, 0xC2, 0x48,
    0xFF, 0x85, 0x20, 0xFF, 0xFF, 0xFF, 0xEB, 0xE5, 0xF2, 0x0F, 0x59, 0xC2,
    0x48, 0xFF, 0x8D, 0x20, 0xFF, 0xFF, 0xFF, 0xEB, 0xD8, 0xF2, 0x48, 0x0F,
    0x2C, 0xC0, 0x48, 0x89, 0xC7, 0xE8, 0x3C, 0x02, 0x00, 0x00, 0xB2, 0x2E,
    0xE8, 0x68, 0xFF, 0xFF, 0xFF, 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x24, 0x40, 0x66, 0x48, 0x0F, 0x6E, 0xD0, 0x48, 0x8B, 0x8D, 0x40,
    0xFF, 0xFF, 0xFF, 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0,
    0x3F, 0x66, 0x48, 0x0F, 0x6E, 0xD8, 0x48, 0x85, 0xC9, 0x74, 0x09, 0xF2,
    0x0F, 0x59, 0xDA, 0x48, 0xFF, 0xC9, 0xEB, 0xF2, 0x48, 0xB8, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xE0, 0x3F, 0x66, 0x48, 0x0F, 0x6E, 0xE0, 0xF2,
    0x0F, 0x5E, 0xE3, 0xF2, 0x0F, 0x58, 0xC4, 0xF2, 0x48, 0x0F, 0x2C, 0xC0,
    0xF2, 0x48, 0x0F, 0x2A, 0xC8, 0xF2, 0x0F, 0x5C, 0xC1, 0xF2, 0x0F, 0x59,
    0xC3, 0xF2, 0x48, 0x0F, 0x2C, 0xC0, 0x49, 0x89, 0xC0, 0x48, 0x8B, 0x8D,
    0x40, 0xFF, 0xFF, 0xFF, 0x48, 0x85, 0xC9, 0x74, 0x2D, 0x4C, 0x89, 0xC0,
    0x31, 0xD2, 0x49, 0xC7, 0xC2, 0x0A, 0x00, 0x00, 0x00, 0x49, 0xF7, 0xF2,
    0x49, 0x89, 0xC0, 0x83, 0xC2, 0x30, 0x52, 0x48, 0xFF, 0xC9, 0x75, 0xE5,
    0x48, 0x8B, 0x8D, 0x40, 0xFF, 0xFF, 0xFF, 0x5A, 0xE8, 0xD0, 0xFE, 0xFF,
    0xFF, 0x48, 0xFF, 0xC9, 0x75, 0xF5, 0xB2, 0x65, 0xE8, 0xC4, 0xFE, 0xFF,
    0xFF, 0xB2, 0x2B, 0x48, 0x8B, 0x85, 0x20, 0xFF, 0xFF, 0xFF, 0x48, 0x85,
    0xC0, 0x79, 0x0C, 0x48, 0xF7, 0xD8, 0x48, 0x89, 0x85, 0x20, 0xFF, 0xFF,
    0xFF, 0xB2, 0x2D, 0xE8, 0xA5, 0xFE, 0xFF, 0xFF, 0x48, 0x8B, 0x85, 0x20,
    0xFF, 0xFF, 0xFF, 0x31, 0xD2, 0x49, 0xC7, 0xC2, 0x0A, 0x00, 0x00, 0x00,
    0x49, 0xF7, 0xF2, 0x49, 0x89, 0xD0, 0x04, 0x30, 0x88, 0xC2, 0xE8, 0x86,
    0xFE, 0xFF, 0xFF, 0x4C, 0x89, 0xC0, 0x04, 0x30, 0x88, 0xC2, 0xE8, 0x7A,
    0xFE, 0xFF, 0xFF, 0xC3, 0x49, 0x83, 0xFD, 0x03, 0x73, 0x09, 0x4A, 0x8B,
    0x44, 0xED, 0xB8, 0x49, 0xFF, 0xC5, 0xC3, 0x4C, 0x89, 0xE8, 0x48, 0x83,
    0xE8, 0x03, 0x48, 0x8B, 0x44, 0xC5, 0x10, 0x49, 0xFF, 0xC5, 0xC3, 0x48,
    0x8B, 0x8D, 0x48, 0xFF, 0xFF, 0xFF, 0x48, 0xC7, 0xC0, 0x00, 0x00, 0x00,
    0x00, 0x48, 0x83, 0xF9, 0x08, 0x73, 0x08, 0x48, 0x8B, 0x84, 0xCD, 0xC0,
    0xFE, 0xFF, 0xFF, 0x48, 0xFF, 0xC1, 0x48, 0x89, 0x8D, 0x48, 0xFF, 0xFF,
    0xFF, 0xC3, 0x66, 0x48, 0x0F, 0x7E, 0xC0, 0x48, 0x85, 0xC0, 0x79, 0x11,
    0xB2, 0x2D, 0xE8, 0x22, 0xFE, 0xFF, 0xFF, 0x48, 0x0F, 0xBA, 0xF0, 0x3F,
    0x66, 0x48, 0x0F, 0x6E, 0xC0, 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x24, 0x40, 0x66, 0x48, 0x0F, 0x6E, 0xD0, 0x48, 0x8B, 0x8D, 0x40,
    0xFF, 0xFF, 0xFF, 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0,
    0x3F, 0x66, 0x48, 0x0F, 0x6E, 0xD8, 0x48, 0x85, 0xC9, 0x74, 0x09, 0xF2,
    0x0F, 0x59, 0xDA, 0x48, 0xFF, 0xC9, 0xEB, 0xF2, 0x48, 0xB8, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xE0, 0x3F, 0x66, 0x48, 0x0F, 0x6E, 0xE0, 0xF2,
    0x0F, 0x5E, 0xE3, 0xF2, 0x0F, 0x58, 0xC4, 0xF2, 0x48, 0x0F, 0x2C, 0xC0,
    0x48, 0x89, 0xC7, 0xE8, 0x8E, 0x00, 0x00, 0x00, 0xF2, 0x48, 0x0F, 0x2C,
    0xC0, 0xF2, 0x48, 0x0F, 0x2A, 0xC8, 0xF2, 0x0F, 0x5C, 0xC1, 0xF2, 0x0F,
    0x59, 0xC3, 0xF2, 0x48, 0x0F, 0x2C, 0xC0, 0x49, 0x89, 0xC0, 0x48, 0x8B,
    0x8D, 0x40, 0xFF, 0xFF, 0xFF, 0x48, 0x85, 0xC9, 0x74, 0x3B, 0xB2, 0x2E,
    0xE8, 0x94, 0xFD, 0xFF, 0xFF, 0x48, 0x8B, 0x8D, 0x40, 0xFF, 0xFF, 0xFF,
    0x4C, 0x89, 0xC0, 0x31, 0xD2, 0x49, 0xC7, 0xC2, 0x0A, 0x00, 0x00, 0x00,
    0x49, 0xF7, 0xF2, 0x49, 0x89, 0xC0, 0x83, 0xC2, 0x30, 0x52, 0x48, 0xFF,
    0xC9, 0x75, 0xE5, 0x48, 0x8B, 0x8D, 0x40, 0xFF, 0xFF, 0xFF, 0x5A, 0xE8,
    0x65, 0xFD, 0xFF, 0xFF, 0x48, 0xFF, 0xC9, 0x75, 0xF5, 0xC3, 0x45, 0x31,
    0xC9, 0x48, 0x85, 0xFF, 0x79, 0x0B, 0x41, 0xB9, 0x2D, 0x00, 0x00, 0x00,
    0x48, 0xF7, 0xDF, 0xEB, 0x10, 0x48, 0x83, 0xBD, 0x30, 0xFF, 0xFF, 0xFF,
    0x00, 0x74, 0x06, 0x41, 0xB9, 0x2B, 0x00, 0x00, 0x00, 0xB9, 0x0A, 0x00,
    0x00, 0x00, 0x31, 0xF6, 0xEB, 0x3A, 0x45, 0x31, 0xC9, 0x48, 0x83, 0xBD,
    0x30, 0xFF, 0xFF, 0xFF, 0x00, 0x74, 0x06, 0x41, 0xB9, 0x2B, 0x00, 0x00,
    0x00, 0xB9, 0x0A, 0x00, 0x00, 0x00, 0x31, 0xF6, 0xEB, 0x1E, 0x45, 0x31,
    0xC9, 0xB9, 0x10, 0x00, 0x00, 0x00, 0xBE, 0x57, 0x00, 0x00, 0x00, 0xEB,
    0x0F, 0x45, 0x31, 0xC9, 0xB9, 0x10, 0x00, 0x00, 0x00, 0xBE, 0x37, 0x00,
    0x00, 0x00, 0xEB, 0x00, 0x48, 0x8D, 0x9D, 0x60, 0xFF, 0xFF, 0xFF, 0x49,
    0x89, 0xD8, 0x48, 0x89, 0xF8, 0x31, 0xD2, 0x48, 0xF7, 0xF1, 0x80, 0xFA,
    0x0A, 0x72, 0x05, 0x40, 0x00, 0xF2, 0xEB, 0x03, 0x80, 0xC2, 0x30, 0x48,
    0xFF, 0xCB, 0x88, 0x13, 0x48, 0x85, 0xC0, 0x75, 0xE4, 0x4C, 0x89, 0xC0,
    0x48, 0x29, 0xD8, 0x45, 0x84, 0xC9, 0x74, 0x03, 0x48, 0xFF, 0xC0, 0x49,
    0x29, 0xC2, 0x4D, 0x85, 0xD2, 0x7E, 0x56, 0x48, 0x83, 0xBD, 0x38, 0xFF,
    0xFF, 0xFF, 0x00, 0x75, 0x0F, 0x41, 0x80, 0xFB, 0x30, 0x74, 0x30, 0xB2,
    0x20, 0xE8, 0x5E, 0x00, 0x00, 0x00, 0xEB, 0x3D, 0x45, 0x84, 0xC9, 0x74,
    0x08, 0x44, 0x88, 0xCA, 0xE8, 0x94, 0xFC, 0xFF, 0xFF, 0x4C, 0x39, 0xC3,
    0x73, 0x0C, 0x8A, 0x13, 0xE8, 0x88, 0xFC, 0xFF, 0xFF, 0x48, 0xFF, 0xC3,
    0xEB, 0xEF, 0xB2, 0x20, 0xE8, 0x37, 0x00, 0x00, 0x00, 0xEB, 0x34, 0x45,
    0x84, 0xC9, 0x74, 0x08, 0x44, 0x88, 0xCA, 0xE8, 0x6D, 0xFC, 0xFF, 0xFF,
    0xB2, 0x30, 0xE8, 0x21, 0x00, 0x00, 0x00, 0xEB, 0x0D, 0x45, 0x84, 0xC9,
    0x74, 0x08, 0x44, 0x88, 0xCA, 0xE8, 0x57, 0xFC, 0xFF, 0xFF, 0x4C, 0x39,
    0xC3, 0x73, 0x0C, 0x8A, 0x13, 0xE8, 0x4B, 0xFC, 0xFF, 0xFF, 0x48, 0xFF,
    0xC3, 0xEB, 0xEF, 0xC3, 0xE8, 0x40, 0xFC, 0xFF, 0xFF, 0x49, 0xFF, 0xCA,
    0x75, 0xF6, 0xC3,
};

static const UCHAR g_BuiltinSprintf[] = {
    0x55, 0x48, 0x89, 0xE5, 0x53, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41,
    0x57, 0x48, 0x81, 0xEC, 0x20, 0x01, 0x00, 0x00, 0xF2, 0x0F, 0x11, 0x85,
    0xC0, 0xFE, 0xFF, 0xFF, 0xF2, 0x0F, 0x11, 0x8D, 0xC8, 0xFE, 0xFF, 0xFF,
    0xF2, 0x0F, 0x11, 0x95, 0xD0, 0xFE, 0xFF, 0xFF, 0xF2, 0x0F, 0x11, 0x9D,
    0xD8, 0xFE, 0xFF, 0xFF, 0xF2, 0x0F, 0x11, 0xA5, 0xE0, 0xFE, 0xFF, 0xFF,
    0xF2, 0x0F, 0x11, 0xAD, 0xE8, 0xFE, 0xFF, 0xFF, 0xF2, 0x0F, 0x11, 0xB5,
    0xF0, 0xFE, 0xFF, 0xFF, 0xF2, 0x0F, 0x11, 0xBD, 0xF8, 0xFE, 0xFF, 0xFF,
    0x48, 0xC7, 0x85, 0x48, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x48,
    0x89, 0x55, 0xB0, 0x48, 0x89, 0x4D, 0xB8, 0x4C, 0x89, 0x45, 0xC0, 0x4C,
    0x89, 0x4D, 0xC8, 0x49, 0x89, 0xFF, 0x49, 0x89, 0xF4, 0x4D, 0x31, 0xED,
    0x49, 0x89, 0xFE, 0x41, 0x0F, 0xB6, 0x04, 0x24, 0x84, 0xC0, 0x0F, 0x84,
    0x8A, 0x02, 0x00, 0x00, 0x3C, 0x25, 0x74, 0x0B, 0x41, 0x88, 0x06, 0x49,
    0xFF, 0xC6, 0x49, 0xFF, 0xC4, 0xEB, 0xE4, 0x49, 0xFF, 0xC4, 0x4D, 0x31,
    0xD2, 0x41, 0xB3, 0x20, 0x48, 0xC7, 0x85, 0x38, 0xFF, 0xFF, 0xFF, 0x00,
    0x00, 0x00, 0x00, 0x48, 0xC7, 0x85, 0x30, 0xFF, 0xFF, 0xFF, 0x00, 0x00,
    0x00, 0x00, 0x48, 0xC7, 0x85, 0x40, 0xFF, 0xFF, 0xFF, 0x06, 0x00, 0x00,
    0x00, 0x41, 0x0F, 0xB6, 0x04, 0x24, 0x3C, 0x2D, 0x74, 0x06, 0x3C, 0x2B,
    0x74, 0x12, 0xEB, 0x20, 0x48, 0xC7, 0x85, 0x38, 0xFF, 0xFF, 0xFF, 0x01,
    0x00, 0x00, 0x00, 0x49, 0xFF, 0xC4, 0xEB, 0xE1, 0x48, 0xC7, 0x85, 0x30,
    0xFF, 0xFF, 0xFF, 0x01, 0x00, 0x00, 0x00, 0x49, 0xFF, 0xC4, 0xEB, 0xD1,
    0x41, 0x0F, 0xB6, 0x04, 0x24, 0x3C, 0x30, 0x75, 0x16, 0x41, 0x0F, 0xB6,
    0x4C, 0x24, 0x01, 0x80, 0xF9, 0x30, 0x72, 0x0B, 0x80, 0xF9, 0x39, 0x77,
    0x06, 0x41, 0xB3, 0x30, 0x49, 0xFF, 0xC4, 0x41, 0x0F, 0xB6, 0x04, 0x24,
    0x3C, 0x30, 0x72, 0x17, 0x3C, 0x39, 0x77, 0x13, 0x4F, 0x8D, 0x14, 0x92,
    0x4F, 0x8D, 0x14, 0x12, 0x83, 0xE8, 0x30, 0x49, 0x01, 0xC2, 0x49, 0xFF,
    0xC4, 0xEB, 0xE0, 0x3C, 0x2E, 0x75, 0x2C, 0x31, 0xC9, 0x49, 0xFF, 0xC4,
    0x41, 0x0F, 0xB6, 0x04, 0x24, 0x3C, 0x30, 0x72, 0x17, 0x3C, 0x39, 0x77,
    0x13, 0x48, 0x8D, 0x0C, 0x89, 0x48, 0x8D, 0x0C, 0x09, 0x83, 0xE8, 0x30,
    0x48, 0x01, 0xC1, 0x49, 0xFF, 0xC4, 0xEB, 0xE0, 0x48, 0x89, 0x8D, 0x40,
    0xFF, 0xFF, 0xFF, 0x41, 0x0F, 0xB6, 0x04, 0x24, 0x3C, 0x6C, 0x75, 0x05,
    0x49, 0xFF, 0xC4, 0xEB, 0xF2, 0x84, 0xC0, 0x74, 0x65, 0x3C, 0x25, 0x0F,
    0x84, 0x97, 0x00, 0x00, 0x00, 0x3C, 0x64, 0x0F, 0x84, 0x9E, 0x00, 0x00,
    0x00, 0x3C, 0x75, 0x0F, 0x84, 0xAB, 0x00, 0x00, 0x00, 0x3C, 0x78, 0x0F,
    0x84, 0xB8, 0x00, 0x00, 0x00, 0x3C, 0x58, 0x0F, 0x84, 0xC5, 0x00, 0x00,
    0x00, 0x3C, 0x70, 0x0F, 0x84, 0xD2, 0x00, 0x00, 0x00, 0x3C, 0x73, 0x0F,
    0x84, 0xF7, 0x00, 0x00, 0x00, 0x3C, 0x63, 0x0F, 0x84, 0x4E, 0x01, 0x00,
    0x00, 0x3C, 0x66, 0x74, 0x44, 0x3C, 0x46, 0x74, 0x40, 0x3C, 0x65, 0x74,
    0x25, 0x3C, 0x45, 0x74, 0x21, 0x41, 0xC6, 0x06, 0x25, 0x49, 0xFF, 0xC6,
    0x41, 0x88, 0x06, 0x49, 0xFF, 0xC6, 0x49, 0xFF, 0xC4, 0xE9, 0xA5, 0xFE,
    0xFF, 0xFF, 0x41, 0xC6, 0x06, 0x25, 0x49, 0xFF, 0xC6, 0xE9, 0x30, 0x01,
    0x00, 0x00, 0xE8, 0x47, 0x01, 0x00, 0x00, 0x66, 0x48, 0x0F, 0x6E, 0xC0,
    0xE8, 0x39, 0x02, 0x00, 0x00, 0x49, 0xFF, 0xC4, 0xE9, 0x82, 0xFE, 0xFF,
    0xFF, 0xE8, 0x30, 0x01, 0x00, 0x00, 0x66, 0x48, 0x0F, 0x6E, 0xC0, 0xE8,
    0x4D, 0x01, 0x00, 0x00, 0x49, 0xFF, 0xC4, 0xE9, 0x6B, 0xFE, 0xFF, 0xFF,
    0x41, 0xC6, 0x06, 0x25, 0x49, 0xFF, 0xC6, 0x49, 0xFF, 0xC4, 0xE9, 0x5C,
    0xFE, 0xFF, 0xFF, 0xE8, 0x86, 0x03, 0x00, 0x00, 0x48, 0x89, 0xC7, 0xE8,
    0x9D, 0x03, 0x00, 0x00, 0x49, 0xFF, 0xC4, 0xE9, 0x47, 0xFE, 0xFF, 0xFF,
    0xE8, 0x71, 0x03, 0x00, 0x00, 0x48, 0x89, 0xC7, 0xE8, 0xB4, 0x03, 0x00,
    0x00, 0x49, 0xFF, 0xC4, 0xE9, 0x32, 0xFE, 0xFF, 0xFF, 0xE8, 0x5C, 0x03,
    0x00, 0x00, 0x48, 0x89, 0xC7, 0xE8, 0xBB, 0x03, 0x00, 0x00, 0x49, 0xFF,
    0xC4, 0xE9, 0x1D, 0xFE, 0xFF, 0xFF, 0xE8, 0x47, 0x03, 0x00, 0x00, 0x48,
    0x89, 0xC7, 0xE8, 0xB5, 0x03, 0x00, 0x00, 0x49, 0xFF, 0xC4, 0xE9, 0x08,
    0xFE, 0xFF, 0xFF, 0xE8, 0x32, 0x03, 0x00, 0x00, 0x48, 0x89, 0xC7, 0x49,
    0x83, 0xFA, 0x02, 0x72, 0x04, 0x49, 0x83, 0xEA, 0x02, 0x41, 0xC6, 0x06,
    0x30, 0x49, 0xFF, 0xC6, 0x41, 0xC6, 0x06, 0x78, 0x49, 0xFF, 0xC6, 0xE8,
    0x79, 0x03, 0x00, 0x00, 0x49, 0xFF, 0xC4, 0xE9, 0xDB, 0xFD, 0xFF, 0xFF,
    0xE8, 0x05, 0x03, 0x00, 0x00, 0x48, 0x89, 0xC3, 0x48, 0x31, 0xC9, 0x80,
    0x3C, 0x0B, 0x00, 0x74, 0x05, 0x48, 0xFF, 0xC1, 0xEB, 0xF5, 0x4D, 0x89,
    0xD1, 0x49, 0x29, 0xC9, 0x7E, 0x16, 0x48, 0x83, 0xBD, 0x38, 0xFF, 0xFF,
    0xFF, 0x00, 0x75, 0x0C, 0x41, 0xC6, 0x06, 0x20, 0x49, 0xFF, 0xC6, 0x49,
    0xFF, 0xC9, 0x75, 0xF4, 0x0F, 0xB6, 0x03, 0x84, 0xC0, 0x74, 0x0B, 0x41,
    0x88, 0x06, 0x49, 0xFF, 0xC6, 0x48, 0xFF, 0xC3, 0xEB, 0xEE, 0x4D, 0x85,
    0xC9, 0x7E, 0x0C, 0x41, 0xC6, 0x06, 0x20, 0x49, 0xFF, 0xC6, 0x49, 0xFF,
    0xC9, 0x75, 0xF4, 0x49, 0xFF, 0xC4, 0xE9, 0x7C, 0xFD, 0xFF, 0xFF, 0xE8,
    0xA6, 0x02, 0x00, 0x00, 0x41, 0x88, 0x06, 0x49, 0xFF, 0xC6, 0x49, 0xFF,
    0xC4, 0xE9, 0x69, 0xFD, 0xFF, 0xFF, 0x41, 0xC6, 0x06, 0x00, 0x4C, 0x89,
    0xF0, 0x4C, 0x29, 0xF8, 0x48, 0x81, 0xC4, 0x20, 0x01, 0x00, 0x00, 0x41,
    0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x5B, 0x5D, 0xC3, 0x48, 0x8B,
    0x8D, 0x48, 0xFF, 0xFF, 0xFF, 0x48, 0xC7, 0xC0, 0x00, 0x00, 0x00, 0x00,
    0x48, 0x83, 0xF9, 0x08, 0x73, 0x08, 0x48, 0x8B, 0x84, 0xCD, 0xC0, 0xFE,
    0xFF, 0xFF, 0x48, 0xFF, 0xC1, 0x48, 0x89, 0x8D, 0x48, 0xFF, 0xFF, 0xFF,
    0xC3, 0x66, 0x48, 0x0F, 0x7E, 0xC0, 0x48, 0x85, 0xC0, 0x79, 0x11, 0x41,
    0xC6, 0x06, 0x2D, 0x49, 0xFF, 0xC6, 0x48, 0x0F, 0xBA, 0xF0, 0x3F, 0x66,
    0x48, 0x0F, 0x6E, 0xC0, 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x24, 0x40, 0x66, 0x48, 0x0F, 0x6E, 0xD0, 0x48, 0x8B, 0x8D, 0x40, 0xFF,
    0xFF, 0xFF, 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0, 0x3F,
    0x66, 0x48, 0x0F, 0x6E, 0xD8, 0x48, 0x85, 0xC9, 0x74, 0x09, 0xF2, 0x0F,
    0x59, 0xDA, 0x48, 0xFF, 0xC9, 0xEB, 0xF2, 0x48, 0xB8, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0xE0, 0x3F, 0x66, 0x48, 0x0F, 0x6E, 0xE0, 0xF2, 0x0F,
    0x5E, 0xE3, 0xF2, 0x0F, 0x58, 0xC4, 0xF2, 0x48, 0x0F, 0x2C, 0xC0, 0x48,
    0x89, 0xC7, 0xE8, 0x2E, 0x02, 0x00, 0x00, 0xF2, 0x48, 0x0F, 0x2C, 0xC0,
    0xF2, 0x48, 0x0F, 0x2A, 0xC8, 0xF2, 0x0F, 0x5C, 0xC1, 0xF2, 0x0F, 0x59,
    0xC3, 0xF2, 0x48, 0x0F, 0x2C, 0xC0, 0x49, 0x89, 0xC0, 0x48, 0x8B, 0x8D,
    0x40, 0xFF, 0xFF, 0xFF, 0x48, 0x85, 0xC9, 0x74, 0x3C, 0x41, 0xC6, 0x06,
    0x2E, 0x49, 0xFF, 0xC6, 0x48, 0x8B, 0x8D, 0x40, 0xFF, 0xFF, 0xFF, 0x4C,
    0x89, 0xC0, 0x31, 0xD2, 0x49, 0xC7, 0xC2, 0x0A, 0x00, 0x00, 0x00, 0x49,
    0xF7, 0xF2, 0x49, 0x89, 0xC0, 0x83, 0xC2, 0x30, 0x52, 0x48, 0xFF, 0xC9,
    0x75, 0xE5, 0x48, 0x8B, 0x8D, 0x40, 0xFF, 0xFF, 0xFF, 0x5A, 0x41, 0x88,
    0x16, 0x49, 0xFF, 0xC6, 0x48, 0xFF, 0xC9, 0x75, 0xF4, 0xC3, 0x66, 0x48,
    0x0F, 0x7E, 0xC0, 0x48, 0x85, 0xC0, 0x79, 0x12, 0xB2, 0x2D, 0x41, 0x88,
    0x16, 0x49, 0xFF, 0xC6, 0x48, 0x0F, 0xBA, 0xF0, 0x3F, 0x66, 0x48, 0x0F,
    0x6E, 0xC0, 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x24, 0x40,
    0x66, 0x48, 0x0F, 0x6E, 0xD0, 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0xF0, 0x3F, 0x66, 0x48, 0x0F, 0x6E, 0xE8, 0x48, 0xC7, 0x85, 0x20,
    0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x66, 0x48, 0x0F, 0x7E, 0xC0,
    0x48, 0x85, 0xC0, 0x74, 0x28, 0x66, 0x0F, 0x2F, 0xC2, 0x73, 0x08, 0x66,
    0x0F, 0x2F, 0xC5, 0x72, 0x0F, 0xEB, 0x1A, 0xF2, 0x0F, 0x5E, 0xC2, 0x48,
    0xFF, 0x85, 0x20, 0xFF, 0xFF, 0xFF, 0xEB, 0xE5, 0xF2, 0x0F, 0x59, 0xC2,
    0x48, 0xFF, 0x8D, 0x20, 0xFF, 0xFF, 0xFF, 0xEB, 0xD8, 0xF2, 0x48, 0x0F,
    0x2C, 0xC0, 0x48, 0x89, 0xC7, 0xE8, 0x47, 0x01, 0x00, 0x00, 0xB2, 0x2E,
    0x41, 0x88, 0x16, 0x49, 0xFF, 0xC6, 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x24, 0x40, 0x66, 0x48, 0x0F, 0x6E, 0xD0, 0x48, 0x8B, 0x8D,
    0x40, 0xFF, 0xFF, 0xFF, 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xF0, 0x3F, 0x66, 0x48, 0x0F, 0x6E, 0xD8, 0x48, 0x85, 0xC9, 0x74, 0x09,
    0xF2, 0x0F, 0x59, 0xDA, 0x48, 0xFF, 0xC9, 0xEB, 0xF2, 0x48, 0xB8, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0xE0, 0x3F, 0x66, 0x48, 0x0F, 0x6E, 0xE0,
    0xF2, 0x0F, 0x5E, 0xE3, 0xF2, 0x0F, 0x58, 0xC4, 0xF2, 0x48, 0x0F, 0x2C,
    0xC0, 0xF2, 0x48, 0x0F, 0x2A, 0xC8, 0xF2, 0x0F, 0x5C, 0xC1, 0xF2, 0x0F,
    0x59, 0xC3, 0xF2, 0x48, 0x0F, 0x2C, 0xC0, 0x49, 0x89, 0xC0, 0x48, 0x8B,
    0x8D, 0x40, 0xFF, 0xFF, 0xFF, 0x48, 0x85, 0xC9, 0x74, 0x2E, 0x4C, 0x89,
    0xC0, 0x31, 0xD2, 0x49, 0xC7, 0xC2, 0x0A, 0x00, 0x00, 0x00, 0x49, 0xF7,
    0xF2, 0x49, 0x89, 0xC0, 0x83, 0xC2, 0x30, 0x52, 0x48, 0xFF, 0xC9, 0x75,
    0xE5, 0x48, 0x8B, 0x8D, 0x40, 0xFF, 0xFF, 0xFF, 0x5A, 0x41, 0x88, 0x16,
    0x49, 0xFF, 0xC6, 0x48, 0xFF, 0xC9, 0x75, 0xF4, 0xB2, 0x65, 0x41, 0x88,
    0x16, 0x49, 0xFF, 0xC6, 0xB2, 0x2B, 0x48, 0x8B, 0x85, 0x20, 0xFF, 0xFF,
    0xFF, 0x48, 0x85, 0xC0, 0x79, 0x0C, 0x48, 0xF7, 0xD8, 0x48, 0x89, 0x85,
    0x20, 0xFF, 0xFF, 0xFF, 0xB2, 0x2D, 0x41, 0x88, 0x16, 0x49, 0xFF, 0xC6,
    0x48, 0x8B, 0x85, 0x20, 0xFF, 0xFF, 0xFF, 0x31, 0xD2, 0x49, 0xC7, 0xC2,
    0x0A, 0x00, 0x00, 0x00, 0x49, 0xF7, 0xF2, 0x49, 0x89, 0xD0, 0x04, 0x30,
    0x88, 0xC2, 0x41, 0x88, 0x16, 0x49, 0xFF, 0xC6, 0x4C, 0x89, 0xC0, 0x04,
    0x30, 0x88, 0xC2, 0x41, 0x88, 0x16, 0x49, 0xFF, 0xC6, 0xC3, 0x49, 0x83,
    0xFD, 0x04, 0x73, 0x09, 0x4A, 0x8B, 0x44, 0xED, 0xB0, 0x49, 0xFF, 0xC5,
    0xC3, 0x4C, 0x89, 0xE8, 0x48, 0x83, 0xE8, 0x04, 0x48, 0x8B, 0x44, 0xC5,
    0x10, 0x49, 0xFF, 0xC5, 0xC3, 0x45, 0x31, 0xC9, 0x48, 0x85, 0xFF, 0x79,
    0x0B, 0x41, 0xB9, 0x2D, 0x00, 0x00, 0x00, 0x48, 0xF7, 0xDF, 0xEB, 0x10,
    0x48, 0x83, 0xBD, 0x30, 0xFF, 0xFF, 0xFF, 0x00, 0x74, 0x06, 0x41, 0xB9,
    0x2B, 0x00, 0x00, 0x00, 0xB9, 0x0A, 0x00, 0x00, 0x00, 0x31, 0xF6, 0xEB,
    0x3A, 0x45, 0x31, 0xC9, 0x48, 0x83, 0xBD, 0x30, 0xFF, 0xFF, 0xFF, 0x00,
    0x74, 0x06, 0x41, 0xB9, 0x2B, 0x00, 0x00, 0x00, 0xB9, 0x0A, 0x00, 0x00,
    0x00, 0x31, 0xF6, 0xEB, 0x1E, 0x45, 0x31, 0xC9, 0xB9, 0x10, 0x00, 0x00,
    0x00, 0xBE, 0x57, 0x00, 0x00, 0x00, 0xEB, 0x0F, 0x45, 0x31, 0xC9, 0xB9,
    0x10, 0x00, 0x00, 0x00, 0xBE, 0x37, 0x00, 0x00, 0x00, 0xEB, 0x00, 0x48,
    0x8D, 0x9D, 0x78, 0xFF, 0xFF, 0xFF, 0x49, 0x89, 0xD8, 0x48, 0x89, 0xF8,
    0x31, 0xD2, 0x48, 0xF7, 0xF1, 0x80, 0xFA, 0x0A, 0x72, 0x05, 0x40, 0x00,
    0xF2, 0xEB, 0x03, 0x80, 0xC2, 0x30, 0x48, 0xFF, 0xCB, 0x88, 0x13, 0x48,
    0x85, 0xC0, 0x75, 0xE4, 0x4C, 0x89, 0xC0, 0x48, 0x29, 0xD8, 0x45, 0x84,
    0xC9, 0x74, 0x03, 0x48, 0xFF, 0xC0, 0x4C, 0x89, 0xD2, 0x48, 0x29, 0xC2,
    0x48, 0x85, 0xD2, 0x7E, 0x53, 0x48, 0x83, 0xBD, 0x38, 0xFF, 0xFF, 0xFF,
    0x00, 0x75, 0x0F, 0x41, 0x80, 0xFB, 0x30, 0x74, 0x2F, 0xB0, 0x20, 0xE8,
    0x5A, 0x00, 0x00, 0x00, 0xEB, 0x3A, 0x45, 0x84, 0xC9, 0x74, 0x06, 0x45,
    0x88, 0x0E, 0x49, 0xFF, 0xC6, 0x4C, 0x39, 0xC3, 0x73, 0x0D, 0x8A, 0x03,
    0x41, 0x88, 0x06, 0x49, 0xFF, 0xC6, 0x48, 0xFF, 0xC3, 0xEB, 0xEE, 0xB0,
    0x20, 0xE8, 0x34, 0x00, 0x00, 0x00, 0xEB, 0x31, 0x45, 0x84, 0xC9, 0x74,
    0x06, 0x45, 0x88, 0x0E, 0x49, 0xFF, 0xC6, 0xB0, 0x30, 0xE8, 0x20, 0x00,
    0x00, 0x00, 0xEB, 0x0B, 0x45, 0x84, 0xC9, 0x74, 0x06, 0x45, 0x88, 0x0E,
    0x49, 0xFF, 0xC6, 0x4C, 0x39, 0xC3, 0x73, 0x0D, 0x8A, 0x03, 0x41, 0x88,
    0x06, 0x49, 0xFF, 0xC6, 0x48, 0xFF, 0xC3, 0xEB, 0xEE, 0xC3, 0x41, 0x88,
    0x06, 0x49, 0xFF, 0xC6, 0x48, 0xFF, 0xCA, 0x75, 0xF5, 0xC3,
};

static const UCHAR g_BuiltinStrncpy[] = {
    0x48, 0x89, 0xF8, 0x48, 0x85, 0xD2, 0x74, 0x28, 0x48, 0x31, 0xC9, 0x44,
    0x0F, 0xB6, 0x04, 0x0E, 0x44, 0x88, 0x04, 0x0F, 0x45, 0x84, 0xC0, 0x74,
    0x09, 0x48, 0xFF, 0xC1, 0x48, 0x39, 0xD1, 0x72, 0xEA, 0xC3, 0x48, 0xFF,
    0xC1, 0x48, 0x39, 0xD1, 0x73, 0x06, 0xC6, 0x04, 0x0F, 0x00, 0xEB, 0xF2,
    0xC3,
};

static const UCHAR g_BuiltinStrcat[] = {
    0x48, 0x89, 0xF8, 0x48, 0x31, 0xC9, 0x80, 0x3C, 0x0F, 0x00, 0x74, 0x05,
    0x48, 0xFF, 0xC1, 0xEB, 0xF5, 0x4D, 0x31, 0xC0, 0x46, 0x0F, 0xB6, 0x0C,
    0x06, 0x44, 0x88, 0x0C, 0x0F, 0x45, 0x84, 0xC9, 0x74, 0x08, 0x48, 0xFF,
    0xC1, 0x49, 0xFF, 0xC0, 0xEB, 0xEA, 0xC3,
};

static const UCHAR g_BuiltinStrtokR[] = {
    0x48, 0x85, 0xFF, 0x75, 0x03, 0x48, 0x8B, 0x3A, 0x48, 0x85, 0xFF, 0x74,
    0x66, 0x0F, 0xB6, 0x07, 0x84, 0xC0, 0x74, 0x58, 0x49, 0x89, 0xF0, 0x45,
    0x0F, 0xB6, 0x08, 0x45, 0x84, 0xC9, 0x74, 0x0F, 0x44, 0x38, 0xC8, 0x74,
    0x05, 0x49, 0xFF, 0xC0, 0xEB, 0xED, 0x48, 0xFF, 0xC7, 0xEB, 0xDE, 0x49,
    0x89, 0xFA, 0x0F, 0xB6, 0x07, 0x84, 0xC0, 0x74, 0x28, 0x49, 0x89, 0xF0,
    0x45, 0x0F, 0xB6, 0x08, 0x45, 0x84, 0xC9, 0x74, 0x0A, 0x44, 0x38, 0xC8,
    0x74, 0x0A, 0x49, 0xFF, 0xC0, 0xEB, 0xED, 0x48, 0xFF, 0xC7, 0xEB, 0xDE,
    0xC6, 0x07, 0x00, 0x48, 0xFF, 0xC7, 0x48, 0x89, 0x3A, 0x4C, 0x89, 0xD0,
    0xC3, 0x48, 0xC7, 0x02, 0x00, 0x00, 0x00, 0x00, 0x4C, 0x89, 0xD0, 0xC3,
    0x48, 0xC7, 0x02, 0x00, 0x00, 0x00, 0x00, 0x31, 0xC0, 0xC3,
};

static const UCHAR g_BuiltinQsort[] = {
    0x55, 0x48, 0x89, 0xE5, 0x53, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41,
    0x57, 0x48, 0x83, 0xEC, 0x48, 0x48, 0x89, 0xFB, 0x49, 0x89, 0xF4, 0x49,
    0x89, 0xD5, 0x49, 0x89, 0xCE, 0x49, 0x83, 0xFC, 0x02, 0x72, 0x7D, 0x48,
    0xC7, 0x45, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x48, 0x8B, 0x45, 0xC0, 0x4C,
    0x89, 0xE1, 0x48, 0xFF, 0xC9, 0x48, 0x39, 0xC8, 0x73, 0x66, 0x4C, 0x89,
    0xE0, 0x48, 0xFF, 0xC8, 0x48, 0x2B, 0x45, 0xC0, 0x48, 0x89, 0x45, 0xB8,
    0x48, 0xC7, 0x45, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x48, 0x8B, 0x45, 0xB0,
    0x48, 0x3B, 0x45, 0xB8, 0x73, 0x40, 0x49, 0x0F, 0xAF, 0xC5, 0x48, 0x8D,
    0x3C, 0x03, 0x4A, 0x8D, 0x34, 0x2F, 0x41, 0xFF, 0xD6, 0x85, 0xC0, 0x7E,
    0x27, 0x48, 0x8B, 0x45, 0xB0, 0x49, 0x0F, 0xAF, 0xC5, 0x48, 0x8D, 0x3C,
    0x03, 0x4A, 0x8D, 0x34, 0x2F, 0x48, 0x31, 0xC9, 0x8A, 0x04, 0x0F, 0x8A,
    0x14, 0x0E, 0x88, 0x14, 0x0F, 0x88, 0x04, 0x0E, 0x48, 0xFF, 0xC1, 0x4C,
    0x39, 0xE9, 0x72, 0xEC, 0x48, 0xFF, 0x45, 0xB0, 0xEB, 0xB6, 0x48, 0xFF,
    0x45, 0xC0, 0xEB, 0x8B, 0x48, 0x83, 0xC4, 0x48, 0x41, 0x5F, 0x41, 0x5E,
    0x41, 0x5D, 0x41, 0x5C, 0x5B, 0x5D, 0xC3,
};

static const UCHAR g_BuiltinBsearch[] = {
    0x53, 0x55, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x83,
    0xEC, 0x08, 0x48, 0x89, 0xFB, 0x49, 0x89, 0xF4, 0x49, 0x89, 0xD5, 0x49,
    0x89, 0xCE, 0x4D, 0x89, 0xC7, 0x4D, 0x85, 0xED, 0x74, 0x3D, 0x4C, 0x89,
    0xE8, 0x48, 0xD1, 0xE8, 0x48, 0x89, 0xC1, 0x49, 0x0F, 0xAF, 0xCE, 0x49,
    0x8D, 0x2C, 0x0C, 0x48, 0x89, 0xDF, 0x48, 0x89, 0xEE, 0x41, 0xFF, 0xD7,
    0x85, 0xC0, 0x74, 0x1A, 0x78, 0x13, 0x4C, 0x89, 0xE8, 0x48, 0xD1, 0xE8,
    0x49, 0x29, 0xC5, 0x49, 0xFF, 0xCD, 0x4E, 0x8D, 0x64, 0x35, 0x00, 0xEB,
    0xC8, 0x49, 0xD1, 0xED, 0xEB, 0xC3, 0x48, 0x89, 0xE8, 0xEB, 0x02, 0x31,
    0xC0, 0x48, 0x83, 0xC4, 0x08, 0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41,
    0x5C, 0x5D, 0x5B, 0xC3,
};

static const UCHAR g_BuiltinRandR[] = {
    0x8B, 0x07, 0x69, 0xC0, 0x6D, 0x4E, 0xC6, 0x41, 0x05, 0x39, 0x30, 0x00,
    0x00, 0x89, 0x07, 0xC1, 0xE8, 0x10, 0x25, 0xFF, 0x7F, 0x00, 0x00, 0xC3,
};

static const UCHAR g_BuiltinAbs[] = {
    0x89, 0xF8, 0x99, 0x31, 0xD0, 0x29, 0xD0, 0xC3,
};

static const UCHAR g_BuiltinLabs[] = {
    0x48, 0x89, 0xF8, 0x48, 0x99, 0x48, 0x31, 0xD0, 0x48, 0x29, 0xD0, 0xC3,
};

static const UCHAR g_BuiltinIsalpha[] = {
    0x40, 0x0F, 0xB6, 0xC7, 0x89, 0xC1, 0x83, 0xE9, 0x41, 0x83, 0xF9, 0x19,
    0x76, 0x0D, 0x89, 0xC1, 0x83, 0xE9, 0x61, 0x83, 0xF9, 0x19, 0x76, 0x03,
    0x31, 0xC0, 0xC3, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3,
};

static const UCHAR g_BuiltinIsdigit[] = {
    0x40, 0x0F, 0xB6, 0xC7, 0x83, 0xE8, 0x30, 0x83, 0xF8, 0x09, 0x76, 0x03,
    0x31, 0xC0, 0xC3, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3,
};

static const UCHAR g_BuiltinIsspace[] = {
    0x40, 0x0F, 0xB6, 0xC7, 0x3C, 0x20, 0x74, 0x0B, 0x83, 0xE8, 0x09, 0x83,
    0xF8, 0x04, 0x76, 0x03, 0x31, 0xC0, 0xC3, 0xB8, 0x01, 0x00, 0x00, 0x00,
    0xC3,
};

static const UCHAR g_BuiltinIsupper[] = {
    0x40, 0x0F, 0xB6, 0xC7, 0x83, 0xE8, 0x41, 0x83, 0xF8, 0x19, 0x76, 0x03,
    0x31, 0xC0, 0xC3, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3,
};

static const UCHAR g_BuiltinIslower[] = {
    0x40, 0x0F, 0xB6, 0xC7, 0x83, 0xE8, 0x61, 0x83, 0xF8, 0x19, 0x76, 0x03,
    0x31, 0xC0, 0xC3, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3,
};

static const UCHAR g_BuiltinIsalnum[] = {
    0x40, 0x0F, 0xB6, 0xC7, 0x89, 0xC1, 0x83, 0xE9, 0x30, 0x83, 0xF9, 0x09,
    0x76, 0x15, 0x89, 0xC1, 0x83, 0xE9, 0x41, 0x83, 0xF9, 0x19, 0x76, 0x0B,
    0x83, 0xE8, 0x61, 0x83, 0xF8, 0x19, 0x76, 0x03, 0x31, 0xC0, 0xC3, 0xB8,
    0x01, 0x00, 0x00, 0x00, 0xC3,
};

static const UCHAR g_BuiltinIsxdigit[] = {
    0x40, 0x0F, 0xB6, 0xC7, 0x89, 0xC1, 0x83, 0xE9, 0x30, 0x83, 0xF9, 0x09,
    0x76, 0x10, 0x89, 0xC1, 0x83, 0xC9, 0x20, 0x83, 0xE9, 0x61, 0x83, 0xF9,
    0x05, 0x76, 0x03, 0x31, 0xC0, 0xC3, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3,
};

static const UCHAR g_BuiltinStrtol[] = {
    0x4D, 0x31, 0xC9, 0x4D, 0x31, 0xD2, 0x49, 0x89, 0xFB, 0x41, 0x0F, 0xB6,
    0x03, 0x3C, 0x20, 0x74, 0x08, 0x3C, 0x09, 0x72, 0x09, 0x3C, 0x0D, 0x77,
    0x05, 0x49, 0xFF, 0xC3, 0xEB, 0xEB, 0x3C, 0x2D, 0x75, 0x0C, 0x49, 0xC7,
    0xC2, 0x01, 0x00, 0x00, 0x00, 0x49, 0xFF, 0xC3, 0xEB, 0x07, 0x3C, 0x2B,
    0x75, 0x03, 0x49, 0xFF, 0xC3, 0x48, 0x85, 0xD2, 0x75, 0x1D, 0x48, 0xC7,
    0xC2, 0x0A, 0x00, 0x00, 0x00, 0x41, 0x0F, 0xB6, 0x03, 0x3C, 0x30, 0x75,
    0x33, 0x41, 0x0F, 0xB6, 0x43, 0x01, 0x83, 0xC8, 0x20, 0x3C, 0x78, 0x74,
    0x1C, 0xEB, 0x25, 0x48, 0x83, 0xFA, 0x10, 0x75, 0x1F, 0x41, 0x0F, 0xB6,
    0x03, 0x3C, 0x30, 0x75, 0x17, 0x41, 0x0F, 0xB6, 0x43, 0x01, 0x83, 0xC8,
    0x20, 0x3C, 0x78, 0x75, 0x0B, 0x48, 0xC7, 0xC2, 0x10, 0x00, 0x00, 0x00,
    0x49, 0x83, 0xC3, 0x02, 0x41, 0x0F, 0xB6, 0x03, 0x84, 0xC0, 0x74, 0x2B,
    0x89, 0xC1, 0x83, 0xE9, 0x30, 0x83, 0xF9, 0x09, 0x76, 0x10, 0x89, 0xC1,
    0x83, 0xC9, 0x20, 0x83, 0xE9, 0x61, 0x83, 0xF9, 0x19, 0x77, 0x14, 0x83,
    0xC1, 0x0A, 0x48, 0x39, 0xD1, 0x73, 0x0C, 0x4C, 0x0F, 0xAF, 0xCA, 0x49,
    0x01, 0xC9, 0x49, 0xFF, 0xC3, 0xEB, 0xCD, 0x48, 0x85, 0xF6, 0x74, 0x03,
    0x4C, 0x89, 0x1E, 0x4C, 0x89, 0xC8, 0x4D, 0x85, 0xD2, 0x74, 0x03, 0x48,
    0xF7, 0xD8, 0xC3,
};

static const UCHAR g_BuiltinMemchr[] = {
    0x48, 0x85, 0xD2, 0x74, 0x14, 0x40, 0x0F, 0xB6, 0xF6, 0x0F, 0xB6, 0x07,
    0x40, 0x38, 0xF0, 0x74, 0x0B, 0x48, 0xFF, 0xC7, 0x48, 0xFF, 0xCA, 0x75,
    0xF0, 0x31, 0xC0, 0xC3, 0x48, 0x89, 0xF8, 0xC3,
};

static const UCHAR g_BuiltinMemrchr[] = {
    0x48, 0x85, 0xD2, 0x74, 0x19, 0x40, 0x0F, 0xB6, 0xF6, 0x48, 0x8D, 0x7C,
    0x17, 0xFF, 0x0F, 0xB6, 0x07, 0x40, 0x38, 0xF0, 0x74, 0x0B, 0x48, 0xFF,
    0xCF, 0x48, 0xFF, 0xCA, 0x75, 0xF0, 0x31, 0xC0, 0xC3, 0x48, 0x89, 0xF8,
    0xC3,
};

static const UCHAR g_BuiltinStrncat[] = {
    0x48, 0x89, 0xF8, 0x48, 0x31, 0xC9, 0x80, 0x3C, 0x0F, 0x00, 0x74, 0x05,
    0x48, 0xFF, 0xC1, 0xEB, 0xF5, 0x4D, 0x31, 0xC0, 0x49, 0x39, 0xD0, 0x73,
    0x16, 0x46, 0x0F, 0xB6, 0x0C, 0x06, 0x45, 0x84, 0xC9, 0x74, 0x0C, 0x44,
    0x88, 0x0C, 0x0F, 0x48, 0xFF, 0xC1, 0x49, 0xFF, 0xC0, 0xEB, 0xE5, 0xC6,
    0x04, 0x0F, 0x00, 0xC3,
};

static const UCHAR g_BuiltinStrspn[] = {
    0x48, 0x31, 0xC9, 0x0F, 0xB6, 0x04, 0x0F, 0x84, 0xC0, 0x74, 0x1B, 0x49,
    0x89, 0xF0, 0x45, 0x0F, 0xB6, 0x08, 0x45, 0x84, 0xC9, 0x74, 0x0F, 0x44,
    0x38, 0xC8, 0x74, 0x05, 0x49, 0xFF, 0xC0, 0xEB, 0xED, 0x48, 0xFF, 0xC1,
    0xEB, 0xDD, 0x48, 0x89, 0xC8, 0xC3,
};

static const UCHAR g_BuiltinStrcspn[] = {
    0x48, 0x31, 0xC9, 0x0F, 0xB6, 0x04, 0x0F, 0x84, 0xC0, 0x74, 0x1B, 0x49,
    0x89, 0xF0, 0x45, 0x0F, 0xB6, 0x08, 0x45, 0x84, 0xC9, 0x74, 0x0A, 0x44,
    0x38, 0xC8, 0x74, 0x0A, 0x49, 0xFF, 0xC0, 0xEB, 0xED, 0x48, 0xFF, 0xC1,
    0xEB, 0xDD, 0x48, 0x89, 0xC8, 0xC3,
};

static const UCHAR g_BuiltinStrpbrk[] = {
    0x0F, 0xB6, 0x07, 0x84, 0xC0, 0x74, 0x1F, 0x49, 0x89, 0xF0, 0x45, 0x0F,
    0xB6, 0x08, 0x45, 0x84, 0xC9, 0x74, 0x0A, 0x44, 0x38, 0xC8, 0x74, 0x0A,
    0x49, 0xFF, 0xC0, 0xEB, 0xED, 0x48, 0xFF, 0xC7, 0xEB, 0xDE, 0x48, 0x89,
    0xF8, 0xC3, 0x31, 0xC0, 0xC3,
};

static const UCHAR g_BuiltinDiv[] = {
    0x89, 0xF8, 0x99, 0xF7, 0xFE, 0x48, 0xC1, 0xE2, 0x20, 0x48, 0x09, 0xD0,
    0xC3,
};

static const UCHAR g_BuiltinLdiv[] = {
    0x48, 0x89, 0xF8, 0x48, 0x99, 0x48, 0xF7, 0xFE, 0xC3,
};

static const UCHAR g_BuiltinStrsep[] = {
    0x48, 0x8B, 0x07, 0x48, 0x85, 0xC0, 0x74, 0x40, 0x49, 0x89, 0xC0, 0x49,
    0x89, 0xC1, 0x41, 0x0F, 0xB6, 0x09, 0x84, 0xC9, 0x74, 0x27, 0x49, 0x89,
    0xF2, 0x41, 0x0F, 0xB6, 0x12, 0x84, 0xD2, 0x74, 0x09, 0x38, 0xD1, 0x74,
    0x0A, 0x49, 0xFF, 0xC2, 0xEB, 0xEF, 0x49, 0xFF, 0xC1, 0xEB, 0xDF, 0x41,
    0xC6, 0x01, 0x00, 0x49, 0xFF, 0xC1, 0x4C, 0x89, 0x0F, 0x4C, 0x89, 0xC0,
    0xC3, 0x48, 0xC7, 0x07, 0x00, 0x00, 0x00, 0x00, 0x4C, 0x89, 0xC0, 0xC3,
    0x31, 0xC0, 0xC3,
};

static const UCHAR g_BuiltinMemmem[] = {
    0x48, 0x85, 0xC9, 0x74, 0x37, 0x48, 0x39, 0xF1, 0x77, 0x36, 0x49, 0x89,
    0xF0, 0x49, 0x29, 0xC8, 0x49, 0xFF, 0xC0, 0x4D, 0x85, 0xC0, 0x74, 0x28,
    0x4D, 0x31, 0xC9, 0x49, 0x39, 0xC9, 0x73, 0x18, 0x42, 0x0F, 0xB6, 0x04,
    0x0F, 0x42, 0x3A, 0x04, 0x0A, 0x75, 0x05, 0x49, 0xFF, 0xC1, 0xEB, 0xEB,
    0x48, 0xFF, 0xC7, 0x49, 0xFF, 0xC8, 0xEB, 0xDB, 0x48, 0x89, 0xF8, 0xC3,
    0x48, 0x89, 0xF8, 0xC3, 0x31, 0xC0, 0xC3,
};

static const UCHAR g_BuiltinBzero[] = {
    0x48, 0x89, 0xF1, 0x31, 0xC0, 0xF3, 0xAA, 0xC3,
};

static const UCHAR g_BuiltinBcopy[] = {
    0x48, 0x89, 0xD1, 0xF3, 0xA4, 0xC3,
};

static const UCHAR g_BuiltinTime[] = {
    0x57, 0xB8, 0xC9, 0x00, 0x00, 0x00, 0x31, 0xFF, 0x0F, 0x05, 0x5F, 0x48,
    0x85, 0xFF, 0x74, 0x03, 0x48, 0x89, 0x07, 0xC3,
};

static const UCHAR g_BuiltinGetpid[] = {
    0xB8, 0x27, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3,
};

static const UCHAR g_BuiltinGetppid[] = {
    0xB8, 0x6E, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3,
};

static const UCHAR g_BuiltinSleep[] = {
    0x48, 0x83, 0xEC, 0x28, 0x48, 0x89, 0x3C, 0x24, 0x48, 0xC7, 0x44, 0x24,
    0x08, 0x00, 0x00, 0x00, 0x00, 0x48, 0x8D, 0x3C, 0x24, 0x48, 0x8D, 0x74,
    0x24, 0x10, 0xB8, 0x23, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x48, 0x85, 0xC0,
    0x74, 0x07, 0x48, 0x8B, 0x44, 0x24, 0x10, 0xEB, 0x02, 0x31, 0xC0, 0x48,
    0x83, 0xC4, 0x28, 0xC3,
};

static const UCHAR g_BuiltinUsleep[] = {
    0x48, 0x83, 0xEC, 0x18, 0x89, 0xF8, 0x31, 0xD2, 0xB9, 0x40, 0x42, 0x0F,
    0x00, 0xF7, 0xF1, 0x48, 0x89, 0x04, 0x24, 0x89, 0xD0, 0x69, 0xC0, 0xE8,
    0x03, 0x00, 0x00, 0x48, 0x89, 0x44, 0x24, 0x08, 0x48, 0x89, 0xE7, 0x31,
    0xF6, 0xB8, 0x23, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x48, 0x83, 0xC4, 0x18,
    0xC3,
};

static const UCHAR g_BuiltinIsatty[] = {
    0x85, 0xFF, 0x78, 0x22, 0x48, 0x83, 0xEC, 0x48, 0xBE, 0x01, 0x54, 0x00,
    0x00, 0x48, 0x89, 0xE2, 0xB8, 0x10, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x48,
    0x83, 0xC4, 0x48, 0x48, 0x85, 0xC0, 0x78, 0x06, 0xB8, 0x01, 0x00, 0x00,
    0x00, 0xC3, 0x31, 0xC0, 0xC3,
};

static const UCHAR g_BuiltinFfs[] = {
    0x89, 0xF8, 0x85, 0xC0, 0x74, 0x06, 0x0F, 0xBC, 0xC0, 0xFF, 0xC0, 0xC3,
    0x31, 0xC0, 0xC3,
};

static const UCHAR g_BuiltinFloor[] = {
    0x48, 0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F, 0x66, 0x48,
    0x0F, 0x6E, 0xC8, 0x66, 0x0F, 0x28, 0xD0, 0x66, 0x0F, 0x54, 0xD1, 0x48,
    0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x43, 0x66, 0x48, 0x0F,
    0x6E, 0xD8, 0x66, 0x0F, 0x2F, 0xD3, 0x73, 0x1D, 0xF2, 0x48, 0x0F, 0x2C,
    0xC0, 0xF2, 0x48, 0x0F, 0x2A, 0xC8, 0x66, 0x0F, 0x2F, 0xC8, 0x76, 0x09,
    0x48, 0x83, 0xE8, 0x01, 0xF2, 0x48, 0x0F, 0x2A, 0xC8, 0x66, 0x0F, 0x28,
    0xC1, 0xC3,
};

static const UCHAR g_BuiltinCeil[] = {
    0x48, 0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F, 0x66, 0x48,
    0x0F, 0x6E, 0xC8, 0x66, 0x0F, 0x28, 0xD0, 0x66, 0x0F, 0x54, 0xD1, 0x48,
    0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x43, 0x66, 0x48, 0x0F,
    0x6E, 0xD8, 0x66, 0x0F, 0x2F, 0xD3, 0x73, 0x1D, 0xF2, 0x48, 0x0F, 0x2C,
    0xC0, 0xF2, 0x48, 0x0F, 0x2A, 0xC8, 0x66, 0x0F, 0x2F, 0xC8, 0x73, 0x09,
    0x48, 0x83, 0xC0, 0x01, 0xF2, 0x48, 0x0F, 0x2A, 0xC8, 0x66, 0x0F, 0x28,
    0xC1, 0xC3,
};

static const UCHAR g_BuiltinSqrt[] = {
    0xF2, 0x0F, 0x51, 0xC0, 0xC3,
};

static const UCHAR g_BuiltinFabs[] = {
    0x48, 0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F, 0x66, 0x48,
    0x0F, 0x6E, 0xC8, 0x66, 0x0F, 0x54, 0xC1, 0xC3,
};

static const UCHAR g_BuiltinRound[] = {
    0x48, 0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F, 0x66, 0x48,
    0x0F, 0x6E, 0xC8, 0x66, 0x0F, 0x28, 0xD0, 0x66, 0x0F, 0x54, 0xD1, 0x48,
    0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x43, 0x66, 0x48, 0x0F,
    0x6E, 0xD8, 0x66, 0x0F, 0x2F, 0xD3, 0x73, 0x3C, 0x66, 0x48, 0x0F, 0x7E,
    0xC0, 0x48, 0x85, 0xC0, 0x78, 0x15, 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0xE0, 0x3F, 0x66, 0x48, 0x0F, 0x6E, 0xC8, 0xF2, 0x0F, 0x58,
    0xC1, 0xEB, 0x13, 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xE0,
    0x3F, 0x66, 0x48, 0x0F, 0x6E, 0xC8, 0xF2, 0x0F, 0x5C, 0xC1, 0xF2, 0x48,
    0x0F, 0x2C, 0xC0, 0xF2, 0x48, 0x0F, 0x2A, 0xC0, 0xC3,
};

static const UCHAR g_BuiltinTrunc[] = {
    0x48, 0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F, 0x66, 0x48,
    0x0F, 0x6E, 0xC8, 0x66, 0x0F, 0x28, 0xD0, 0x66, 0x0F, 0x54, 0xD1, 0x48,
    0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x43, 0x66, 0x48, 0x0F,
    0x6E, 0xD8, 0x66, 0x0F, 0x2F, 0xD3, 0x73, 0x0A, 0xF2, 0x48, 0x0F, 0x2C,
    0xC0, 0xF2, 0x48, 0x0F, 0x2A, 0xC0, 0xC3,
};

static const UCHAR g_BuiltinSin[] = {
    0x48, 0x83, 0xEC, 0x18, 0x66, 0x0F, 0xD6, 0x04, 0x24, 0xDD, 0x04, 0x24,
    0xD9, 0xFE, 0xDD, 0x1C, 0x24, 0xF3, 0x0F, 0x7E, 0x04, 0x24, 0x48, 0x83,
    0xC4, 0x18, 0xC3,
};

static const UCHAR g_BuiltinCos[] = {
    0x48, 0x83, 0xEC, 0x18, 0x66, 0x0F, 0xD6, 0x04, 0x24, 0xDD, 0x04, 0x24,
    0xD9, 0xFF, 0xDD, 0x1C, 0x24, 0xF3, 0x0F, 0x7E, 0x04, 0x24, 0x48, 0x83,
    0xC4, 0x18, 0xC3,
};

static const UCHAR g_BuiltinTan[] = {
    0x48, 0x83, 0xEC, 0x18, 0x66, 0x0F, 0xD6, 0x04, 0x24, 0xDD, 0x04, 0x24,
    0xD9, 0xF2, 0xDD, 0xD8, 0xDD, 0x1C, 0x24, 0xF3, 0x0F, 0x7E, 0x04, 0x24,
    0x48, 0x83, 0xC4, 0x18, 0xC3,
};

static const UCHAR g_BuiltinAtan[] = {
    0x48, 0x83, 0xEC, 0x18, 0x66, 0x0F, 0xD6, 0x04, 0x24, 0xDD, 0x04, 0x24,
    0xD9, 0xE8, 0xD9, 0xF3, 0xDD, 0x1C, 0x24, 0xF3, 0x0F, 0x7E, 0x04, 0x24,
    0x48, 0x83, 0xC4, 0x18, 0xC3,
};

static const UCHAR g_BuiltinAtan2[] = {
    0x48, 0x83, 0xEC, 0x18, 0x66, 0x0F, 0xD6, 0x0C, 0x24, 0x66, 0x0F, 0xD6,
    0x44, 0x24, 0x08, 0xDD, 0x44, 0x24, 0x08, 0xDD, 0x04, 0x24, 0xD9, 0xF3,
    0xDD, 0x1C, 0x24, 0xF3, 0x0F, 0x7E, 0x04, 0x24, 0x48, 0x83, 0xC4, 0x18,
    0xC3,
};

static const UCHAR g_BuiltinExp[] = {
    0x48, 0x83, 0xEC, 0x18, 0x66, 0x0F, 0xD6, 0x04, 0x24, 0xDD, 0x04, 0x24,
    0xD9, 0xEA, 0xDE, 0xC9, 0xD9, 0xC0, 0xD9, 0xFC, 0xD9, 0xC9, 0xD8, 0xE1,
    0xD9, 0xF0, 0xD9, 0xE8, 0xDE, 0xC1, 0xD9, 0xFD, 0xDD, 0xD9, 0xDD, 0x1C,
    0x24, 0xF3, 0x0F, 0x7E, 0x04, 0x24, 0x48, 0x83, 0xC4, 0x18, 0xC3,
};

static const UCHAR g_BuiltinLog[] = {
    0x48, 0x83, 0xEC, 0x18, 0x66, 0x0F, 0xD6, 0x04, 0x24, 0xD9, 0xED, 0xDD,
    0x04, 0x24, 0xD9, 0xF1, 0xDD, 0x1C, 0x24, 0xF3, 0x0F, 0x7E, 0x04, 0x24,
    0x48, 0x83, 0xC4, 0x18, 0xC3,
};

static const UCHAR g_BuiltinLog10[] = {
    0x48, 0x83, 0xEC, 0x18, 0x66, 0x0F, 0xD6, 0x04, 0x24, 0xD9, 0xEC, 0xDD,
    0x04, 0x24, 0xD9, 0xF1, 0xDD, 0x1C, 0x24, 0xF3, 0x0F, 0x7E, 0x04, 0x24,
    0x48, 0x83, 0xC4, 0x18, 0xC3,
};

static const UCHAR g_BuiltinPow[] = {
    0x48, 0x83, 0xEC, 0x18, 0x66, 0x0F, 0xD6, 0x0C, 0x24, 0x66, 0x0F, 0xD6,
    0x44, 0x24, 0x08, 0xDD, 0x04, 0x24, 0xDD, 0x44, 0x24, 0x08, 0xD9, 0xF1,
    0xD9, 0xC0, 0xD9, 0xFC, 0xD9, 0xC9, 0xD8, 0xE1, 0xD9, 0xF0, 0xD9, 0xE8,
    0xDE, 0xC1, 0xD9, 0xFD, 0xDD, 0xD9, 0xDD, 0x1C, 0x24, 0xF3, 0x0F, 0x7E,
    0x04, 0x24, 0x48, 0x83, 0xC4, 0x18, 0xC3,
};

static const UCHAR g_BuiltinAsin[] = {
    0x48, 0x83, 0xEC, 0x18, 0x66, 0x0F, 0x28, 0xC8, 0xF2, 0x0F, 0x59, 0xC9,
    0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0, 0x3F, 0x66, 0x48,
    0x0F, 0x6E, 0xD0, 0xF2, 0x0F, 0x5C, 0xD1, 0xF2, 0x0F, 0x51, 0xD2, 0x66,
    0x0F, 0xD6, 0x14, 0x24, 0x66, 0x0F, 0xD6, 0x44, 0x24, 0x08, 0xDD, 0x44,
    0x24, 0x08, 0xDD, 0x04, 0x24, 0xD9, 0xF3, 0xDD, 0x1C, 0x24, 0xF3, 0x0F,
    0x7E, 0x04, 0x24, 0x48, 0x83, 0xC4, 0x18, 0xC3,
};

static const UCHAR g_BuiltinAcos[] = {
    0x48, 0x83, 0xEC, 0x18, 0x66, 0x0F, 0x28, 0xC8, 0xF2, 0x0F, 0x59, 0xC9,
    0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0, 0x3F, 0x66, 0x48,
    0x0F, 0x6E, 0xD0, 0xF2, 0x0F, 0x5C, 0xD1, 0xF2, 0x0F, 0x51, 0xD2, 0x66,
    0x0F, 0xD6, 0x04, 0x24, 0x66, 0x0F, 0xD6, 0x54, 0x24, 0x08, 0xDD, 0x44,
    0x24, 0x08, 0xDD, 0x04, 0x24, 0xD9, 0xF3, 0xDD, 0x1C, 0x24, 0xF3, 0x0F,
    0x7E, 0x04, 0x24, 0x48, 0x83, 0xC4, 0x18, 0xC3,
};

static const UCHAR g_BuiltinSscanf[] = {
    0x55, 0x48, 0x89, 0xE5, 0x53, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41,
    0x57, 0x48, 0x83, 0xEC, 0x38, 0x48, 0x89, 0x55, 0xB8, 0x48, 0x89, 0x4D,
    0xC0, 0x4C, 0x89, 0x45, 0xC8, 0x4C, 0x89, 0x4D, 0xD0, 0x49, 0x89, 0xFC,
    0x49, 0x89, 0xF5, 0x4D, 0x31, 0xF6, 0x4D, 0x31, 0xFF, 0x41, 0x0F, 0xB6,
    0x45, 0x00, 0x84, 0xC0, 0x0F, 0x84, 0x44, 0x02, 0x00, 0x00, 0x3C, 0x25,
    0x74, 0x31, 0x3C, 0x20, 0x74, 0x12, 0x41, 0x38, 0x04, 0x24, 0x0F, 0x85,
    0x32, 0x02, 0x00, 0x00, 0x49, 0xFF, 0xC5, 0x49, 0xFF, 0xC4, 0xEB, 0xD9,
    0x41, 0x0F, 0xB6, 0x04, 0x24, 0x3C, 0x20, 0x74, 0x08, 0x3C, 0x09, 0x72,
    0x09, 0x3C, 0x0D, 0x77, 0x05, 0x49, 0xFF, 0xC4, 0xEB, 0xEA, 0x49, 0xFF,
    0xC5, 0xEB, 0xBE, 0x49, 0xFF, 0xC5, 0x41, 0x0F, 0xB6, 0x45, 0x00, 0x3C,
    0x6C, 0x75, 0x05, 0x49, 0xFF, 0xC5, 0xEB, 0xF2, 0x3C, 0x64, 0x0F, 0x84,
    0xA4, 0x00, 0x00, 0x00, 0x3C, 0x75, 0x0F, 0x84, 0x19, 0x01, 0x00, 0x00,
    0x3C, 0x78, 0x0F, 0x84, 0x70, 0x01, 0x00, 0x00, 0x3C, 0x73, 0x74, 0x49,
    0x3C, 0x63, 0x74, 0x1F, 0x3C, 0x25, 0x74, 0x05, 0xE9, 0xD5, 0x01, 0x00,
    0x00, 0x41, 0x80, 0x3C, 0x24, 0x25, 0x0F, 0x85, 0xCA, 0x01, 0x00, 0x00,
    0x49, 0xFF, 0xC4, 0x49, 0xFF, 0xC5, 0xE9, 0x6E, 0xFF, 0xFF, 0xFF, 0x41,
    0x0F, 0xB6, 0x04, 0x24, 0x84, 0xC0, 0x0F, 0x84, 0xB2, 0x01, 0x00, 0x00,
    0x41, 0x88, 0xC0, 0xE8, 0xD3, 0x01, 0x00, 0x00, 0x44, 0x88, 0x00, 0x49,
    0xFF, 0xC4, 0x49, 0xFF, 0xC7, 0x49, 0xFF, 0xC5, 0xE9, 0x48, 0xFF, 0xFF,
    0xFF, 0xE8, 0xA6, 0x01, 0x00, 0x00, 0x41, 0x0F, 0xB6, 0x04, 0x24, 0x84,
    0xC0, 0x0F, 0x84, 0x87, 0x01, 0x00, 0x00, 0xE8, 0xAB, 0x01, 0x00, 0x00,
    0x48, 0x89, 0xC3, 0x41, 0x0F, 0xB6, 0x04, 0x24, 0x84, 0xC0, 0x74, 0x16,
    0x3C, 0x20, 0x74, 0x12, 0x3C, 0x09, 0x72, 0x04, 0x3C, 0x0D, 0x76, 0x0A,
    0x88, 0x03, 0x48, 0xFF, 0xC3, 0x49, 0xFF, 0xC4, 0xEB, 0xE1, 0xC6, 0x03,
    0x00, 0x49, 0xFF, 0xC7, 0x49, 0xFF, 0xC5, 0xE9, 0x01, 0xFF, 0xFF, 0xFF,
    0xE8, 0x5F, 0x01, 0x00, 0x00, 0x41, 0x0F, 0xB6, 0x04, 0x24, 0x84, 0xC0,
    0x0F, 0x84, 0x40, 0x01, 0x00, 0x00, 0x4D, 0x31, 0xC0, 0x4D, 0x31, 0xC9,
    0x48, 0x31, 0xDB, 0x3C, 0x2D, 0x75, 0x0C, 0x49, 0xC7, 0xC1, 0x01, 0x00,
    0x00, 0x00, 0x49, 0xFF, 0xC4, 0xEB, 0x07, 0x3C, 0x2B, 0x75, 0x03, 0x49,
    0xFF, 0xC4, 0x41, 0x0F, 0xB6, 0x04, 0x24, 0x89, 0xC1, 0x83, 0xE9, 0x30,
    0x83, 0xF9, 0x09, 0x77, 0x17, 0x4F, 0x8D, 0x04, 0x80, 0x4F, 0x8D, 0x04,
    0x00, 0x49, 0x01, 0xC8, 0x49, 0xFF, 0xC4, 0x48, 0xC7, 0xC3, 0x01, 0x00,
    0x00, 0x00, 0xEB, 0xDA, 0x48, 0x85, 0xDB, 0x74, 0x1B, 0x4D, 0x85, 0xC9,
    0x74, 0x03, 0x49, 0xF7, 0xD8, 0xE8, 0x11, 0x01, 0x00, 0x00, 0x4C, 0x89,
    0x00, 0x49, 0xFF, 0xC7, 0x49, 0xFF, 0xC5, 0xE9, 0x89, 0xFE, 0xFF, 0xFF,
    0xE9, 0xD5, 0x00, 0x00, 0x00, 0xE8, 0xE2, 0x00, 0x00, 0x00, 0x41, 0x0F,
    0xB6, 0x04, 0x24, 0x84, 0xC0, 0x0F, 0x84, 0xC3, 0x00, 0x00, 0x00, 0x4D,
    0x31, 0xC0, 0x48, 0x31, 0xDB, 0x3C, 0x2B, 0x75, 0x03, 0x49, 0xFF, 0xC4,
    0x41, 0x0F, 0xB6, 0x04, 0x24, 0x89, 0xC1, 0x83, 0xE9, 0x30, 0x83, 0xF9,
    0x09, 0x77, 0x17, 0x4F, 0x8D, 0x04, 0x80, 0x4F, 0x8D, 0x04, 0x00, 0x49,
    0x01, 0xC8, 0x49, 0xFF, 0xC4, 0x48, 0xC7, 0xC3, 0x01, 0x00, 0x00, 0x00,
    0xEB, 0xDA, 0x48, 0x85, 0xDB, 0x74, 0x13, 0xE8, 0xAF, 0x00, 0x00, 0x00,
    0x4C, 0x89, 0x00, 0x49, 0xFF, 0xC7, 0x49, 0xFF, 0xC5, 0xE9, 0x27, 0xFE,
    0xFF, 0xFF, 0xEB, 0x76, 0xE8, 0x83, 0x00, 0x00, 0x00, 0x41, 0x0F, 0xB6,
    0x04, 0x24, 0x84, 0xC0, 0x74, 0x68, 0x4D, 0x31, 0xC0, 0x48, 0x31, 0xDB,
    0x3C, 0x30, 0x75, 0x12, 0x41, 0x0F, 0xB6, 0x4C, 0x24, 0x01, 0x83, 0xC9,
    0x20, 0x80, 0xF9, 0x78, 0x75, 0x04, 0x49, 0x83, 0xC4, 0x02, 0x41, 0x0F,
    0xB6, 0x04, 0x24, 0x89, 0xC1, 0x83, 0xE9, 0x30, 0x83, 0xF9, 0x09, 0x76,
    0x10, 0x89, 0xC1, 0x83, 0xC9, 0x20, 0x83, 0xE9, 0x61, 0x83, 0xF9, 0x05,
    0x77, 0x16, 0x83, 0xC1, 0x0A, 0x49, 0xC1, 0xE0, 0x04, 0x49, 0x01, 0xC8,
    0x49, 0xFF, 0xC4, 0x48, 0xC7, 0xC3, 0x01, 0x00, 0x00, 0x00, 0xEB, 0xCE,
    0x48, 0x85, 0xDB, 0x74, 0x13, 0xE8, 0x39, 0x00, 0x00, 0x00, 0x4C, 0x89,
    0x00, 0x49, 0xFF, 0xC7, 0x49, 0xFF, 0xC5, 0xE9, 0xB1, 0xFD, 0xFF, 0xFF,
    0xEB, 0x00, 0x4C, 0x89, 0xF8, 0x48, 0x83, 0xC4, 0x38, 0x41, 0x5F, 0x41,
    0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x5B, 0x5D, 0xC3, 0x41, 0x0F, 0xB6, 0x04,
    0x24, 0x3C, 0x20, 0x74, 0x08, 0x3C, 0x09, 0x72, 0x09, 0x3C, 0x0D, 0x77,
    0x05, 0x49, 0xFF, 0xC4, 0xEB, 0xEA, 0xC3, 0x49, 0x83, 0xFE, 0x04, 0x73,
    0x09, 0x4A, 0x8B, 0x44, 0xF5, 0xB8, 0x49, 0xFF, 0xC6, 0xC3, 0x4C, 0x89,
    0xF0, 0x48, 0x83, 0xE8, 0x04, 0x48, 0x8B, 0x44, 0xC5, 0x10, 0x49, 0xFF,
    0xC6, 0xC3,
};

static const UCHAR g_BuiltinStrrchr[] = {
    0x4D, 0x31, 0xC0, 0x4D, 0x31, 0xC9, 0x42, 0x0F, 0xB6, 0x04, 0x07, 0x84,
    0xC0, 0x74, 0x0E, 0x40, 0x38, 0xF0, 0x75, 0x04, 0x4E, 0x8D, 0x0C, 0x07,
    0x49, 0xFF, 0xC0, 0xEB, 0xE9, 0x40, 0x84, 0xF6, 0x74, 0x04, 0x4C, 0x89,
    0xC8, 0xC3, 0x4A, 0x8D, 0x04, 0x07, 0xC3,
};

static const UCHAR g_BuiltinToupper[] = {
    0x48, 0x89, 0xF8, 0x3C, 0x61, 0x72, 0x06, 0x3C, 0x7A, 0x77, 0x02, 0x2C,
    0x20, 0xC3,
};

static const UCHAR g_BuiltinTolower[] = {
    0x48, 0x89, 0xF8, 0x3C, 0x41, 0x72, 0x06, 0x3C, 0x5A, 0x77, 0x02, 0x04,
    0x20, 0xC3,
};

static const UCHAR g_BuiltinStrstr[] = {
    0x0F, 0xB6, 0x06, 0x84, 0xC0, 0x74, 0x36, 0x0F, 0xB6, 0x07, 0x84, 0xC0,
    0x74, 0x2B, 0x49, 0x89, 0xF8, 0x49, 0x89, 0xF1, 0x41, 0x0F, 0xB6, 0x01,
    0x84, 0xC0, 0x74, 0x19, 0x41, 0x0F, 0xB6, 0x10, 0x84, 0xD2, 0x74, 0x15,
    0x38, 0xD0, 0x75, 0x08, 0x49, 0xFF, 0xC0, 0x49, 0xFF, 0xC1, 0xEB, 0xE4,
    0x48, 0xFF, 0xC7, 0xEB, 0xD2, 0x48, 0x89, 0xF8, 0xC3, 0x48, 0x31, 0xC0,
    0xC3, 0x48, 0x89, 0xF8, 0xC3,
};

static const UCHAR g_BuiltinAtoi[] = {
    0x31, 0xC0, 0x45, 0x31, 0xC0, 0x0F, 0xB6, 0x17,
    0x80, 0xFA, 0x2D, 0x75, 0x09, 0x41, 0xB8, 0x01,
    0x00, 0x00, 0x00, 0x48, 0xFF, 0xC7, 0x0F, 0xB6,
    0x17, 0x84, 0xD2, 0x74, 0x15, 0x80, 0xEA, 0x30,
    0x80, 0xFA, 0x09, 0x77, 0x0D, 0x6B, 0xC0, 0x0A,
    0x0F, 0xB6, 0xD2, 0x01, 0xD0, 0x48, 0xFF, 0xC7,
    0xEB, 0xE4, 0x45, 0x85, 0xC0, 0x74, 0x03, 0x48,
    0xF7, 0xD8, 0xC3,
};

static const UCHAR g_BuiltinStrchr[] = {
    0x48, 0x89, 0xF8, 0x0F, 0xB6, 0x10, 0x40, 0x38,
    0xF2, 0x74, 0x0D, 0x84, 0xD2, 0x74, 0x05, 0x48,
    0xFF, 0xC0, 0xEB, 0xEF, 0x48, 0x31, 0xC0, 0xC3,
    0xC3,
};

static const UCHAR g_BuiltinCalloc[] = {
    0x48, 0x89, 0xF8, 0x48, 0x0F, 0xAF, 0xC6, 0x48,
    0x83, 0xC0, 0x0F, 0x48, 0x83, 0xE0, 0xF0, 0x49,
    0x89, 0xC0, 0x48, 0xC7, 0xC0, 0x0C, 0x00, 0x00,
    0x00, 0x48, 0x31, 0xFF, 0x0F, 0x05, 0x49, 0x89,
    0xC1, 0x4C, 0x89, 0xCF, 0x4C, 0x01, 0xC7, 0x48,
    0xC7, 0xC0, 0x0C, 0x00, 0x00, 0x00, 0x0F, 0x05,
    0x4C, 0x89, 0xCF, 0x4C, 0x89, 0xC1, 0x31, 0xC0,
    0xF3, 0xAA, 0x4C, 0x89, 0xC8, 0xC3,
};

static const UCHAR g_BuiltinItoa[] = {
    0x49, 0x89, 0xF0, 0x48, 0x89, 0xF0, 0x48, 0x85,
    0xFF, 0x7D, 0x0A, 0x41, 0xC6, 0x00, 0x2D, 0x49,
    0xFF, 0xC0, 0x48, 0xF7, 0xDF, 0x48, 0x85, 0xFF,
    0x75, 0x09, 0x41, 0xC6, 0x00, 0x30, 0x49, 0xFF,
    0xC0, 0xEB, 0x2C, 0x31, 0xC9, 0x48, 0x89, 0xF8,
    0x31, 0xD2, 0x49, 0xC7, 0xC1, 0x0A, 0x00, 0x00,
    0x00, 0x49, 0xF7, 0xF1, 0x52, 0x48, 0xFF, 0xC1,
    0x48, 0x89, 0xC7, 0x48, 0x85, 0xC0, 0x75, 0xE5,
    0x5A, 0x80, 0xC2, 0x30, 0x41, 0x88, 0x10, 0x49,
    0xFF, 0xC0, 0x48, 0xFF, 0xC9, 0x75, 0xF1, 0x41,
    0xC6, 0x00, 0x00, 0x48, 0x89, 0xF0, 0xC3,
};

static const LX_BUILTIN_DEF g_Builtins[LX_BUILTIN_COUNT] = {
    { "memcpy", g_BuiltinMemcpy, sizeof(g_BuiltinMemcpy) },
    { "memset", g_BuiltinMemset, sizeof(g_BuiltinMemset) },
    { "strlen", g_BuiltinStrlen, sizeof(g_BuiltinStrlen) },
    { "strcmp", g_BuiltinStrcmp, sizeof(g_BuiltinStrcmp) },
    { "strcpy", g_BuiltinStrcpy, sizeof(g_BuiltinStrcpy) },
    { "memcmp", g_BuiltinMemcmp, sizeof(g_BuiltinMemcmp) },
    { "memmove", g_BuiltinMemmove, sizeof(g_BuiltinMemmove) },
    { "strncmp", g_BuiltinStrncmp, sizeof(g_BuiltinStrncmp) },
    { "calloc", g_BuiltinCalloc, sizeof(g_BuiltinCalloc) },
    { "itoa", g_BuiltinItoa, sizeof(g_BuiltinItoa) },
    { "atoi", g_BuiltinAtoi, sizeof(g_BuiltinAtoi) },
        { "strchr", g_BuiltinStrchr, sizeof(g_BuiltinStrchr) },
    { "printf", g_BuiltinPrintf, sizeof(g_BuiltinPrintf) },
    { "strstr", g_BuiltinStrstr, sizeof(g_BuiltinStrstr) },
    { "sprintf", g_BuiltinSprintf, sizeof(g_BuiltinSprintf) },
    { "toupper", g_BuiltinToupper, sizeof(g_BuiltinToupper) },
    { "tolower", g_BuiltinTolower, sizeof(g_BuiltinTolower) },
    { "snprintf", g_BuiltinSnprintf, sizeof(g_BuiltinSnprintf) },
    { "strncpy", g_BuiltinStrncpy, sizeof(g_BuiltinStrncpy) },
    { "strcat", g_BuiltinStrcat, sizeof(g_BuiltinStrcat) },
    { "strrchr", g_BuiltinStrrchr, sizeof(g_BuiltinStrrchr) },
    { "strtok_r", g_BuiltinStrtokR, sizeof(g_BuiltinStrtokR) },
    { "qsort", g_BuiltinQsort, sizeof(g_BuiltinQsort) },
    { "bsearch", g_BuiltinBsearch, sizeof(g_BuiltinBsearch) },
    { "rand_r", g_BuiltinRandR, sizeof(g_BuiltinRandR) },
    { "abs", g_BuiltinAbs, sizeof(g_BuiltinAbs) },
    { "labs", g_BuiltinLabs, sizeof(g_BuiltinLabs) },
    { "isalpha", g_BuiltinIsalpha, sizeof(g_BuiltinIsalpha) },
    { "isdigit", g_BuiltinIsdigit, sizeof(g_BuiltinIsdigit) },
    { "isspace", g_BuiltinIsspace, sizeof(g_BuiltinIsspace) },
    { "isupper", g_BuiltinIsupper, sizeof(g_BuiltinIsupper) },
    { "islower", g_BuiltinIslower, sizeof(g_BuiltinIslower) },
    { "isalnum", g_BuiltinIsalnum, sizeof(g_BuiltinIsalnum) },
    { "isxdigit", g_BuiltinIsxdigit, sizeof(g_BuiltinIsxdigit) },
    { "strtol", g_BuiltinStrtol, sizeof(g_BuiltinStrtol) },
    { "memchr", g_BuiltinMemchr, sizeof(g_BuiltinMemchr) },
    { "memrchr", g_BuiltinMemrchr, sizeof(g_BuiltinMemrchr) },
    { "strncat", g_BuiltinStrncat, sizeof(g_BuiltinStrncat) },
    { "strspn", g_BuiltinStrspn, sizeof(g_BuiltinStrspn) },
    { "strcspn", g_BuiltinStrcspn, sizeof(g_BuiltinStrcspn) },
    { "strpbrk", g_BuiltinStrpbrk, sizeof(g_BuiltinStrpbrk) },
    { "sscanf", g_BuiltinSscanf, sizeof(g_BuiltinSscanf) },
    { "div", g_BuiltinDiv, sizeof(g_BuiltinDiv) },
    { "ldiv", g_BuiltinLdiv, sizeof(g_BuiltinLdiv) },
    { "strsep", g_BuiltinStrsep, sizeof(g_BuiltinStrsep) },
    { "memmem", g_BuiltinMemmem, sizeof(g_BuiltinMemmem) },
    { "bzero", g_BuiltinBzero, sizeof(g_BuiltinBzero) },
    { "bcopy", g_BuiltinBcopy, sizeof(g_BuiltinBcopy) },
    { "time", g_BuiltinTime, sizeof(g_BuiltinTime) },
    { "getpid", g_BuiltinGetpid, sizeof(g_BuiltinGetpid) },
    { "getppid", g_BuiltinGetppid, sizeof(g_BuiltinGetppid) },
    { "sleep", g_BuiltinSleep, sizeof(g_BuiltinSleep) },
    { "usleep", g_BuiltinUsleep, sizeof(g_BuiltinUsleep) },
    { "isatty", g_BuiltinIsatty, sizeof(g_BuiltinIsatty) },
    { "ffs", g_BuiltinFfs, sizeof(g_BuiltinFfs) },
    { "floor", g_BuiltinFloor, sizeof(g_BuiltinFloor) },
    { "ceil", g_BuiltinCeil, sizeof(g_BuiltinCeil) },
    { "sqrt", g_BuiltinSqrt, sizeof(g_BuiltinSqrt) },
    { "fabs", g_BuiltinFabs, sizeof(g_BuiltinFabs) },
    { "round", g_BuiltinRound, sizeof(g_BuiltinRound) },
    { "trunc", g_BuiltinTrunc, sizeof(g_BuiltinTrunc) },
    { "sin", g_BuiltinSin, sizeof(g_BuiltinSin) },
    { "cos", g_BuiltinCos, sizeof(g_BuiltinCos) },
    { "tan", g_BuiltinTan, sizeof(g_BuiltinTan) },
    { "atan", g_BuiltinAtan, sizeof(g_BuiltinAtan) },
    { "atan2", g_BuiltinAtan2, sizeof(g_BuiltinAtan2) },
    { "exp", g_BuiltinExp, sizeof(g_BuiltinExp) },
    { "log", g_BuiltinLog, sizeof(g_BuiltinLog) },
    { "log10", g_BuiltinLog10, sizeof(g_BuiltinLog10) },
    { "pow", g_BuiltinPow, sizeof(g_BuiltinPow) },
    { "asin", g_BuiltinAsin, sizeof(g_BuiltinAsin) },
    { "acos", g_BuiltinAcos, sizeof(g_BuiltinAcos) }
};

static ULONG LxBuildMallocCode(ULONG64 BrkAddress, UCHAR *Out, ULONG OutSize)
{
    ULONG pos = 0;

    UNREFERENCED_PARAMETER(BrkAddress);

    if (Out == NULL || OutSize < LX_BUILTIN_MALLOC_MAX)
    {
        return 0;
    }

    Out[pos++] = 0x49;
    Out[pos++] = 0x89;
    Out[pos++] = 0xf8;
    Out[pos++] = 0x48;
    Out[pos++] = 0xc7;
    Out[pos++] = 0xc0;
    Out[pos++] = 0x0c;
    Out[pos++] = 0x00;
    Out[pos++] = 0x00;
    Out[pos++] = 0x00;
    Out[pos++] = 0x48;
    Out[pos++] = 0x31;
    Out[pos++] = 0xff;
    Out[pos++] = 0x0f;
    Out[pos++] = 0x05;
    Out[pos++] = 0x49;
    Out[pos++] = 0x89;
    Out[pos++] = 0xc1;
    Out[pos++] = 0x49;
    Out[pos++] = 0x83;
    Out[pos++] = 0xc0;
    Out[pos++] = 0x0f;
    Out[pos++] = 0x49;
    Out[pos++] = 0x83;
    Out[pos++] = 0xe0;
    Out[pos++] = 0xf0;
    Out[pos++] = 0x4c;
    Out[pos++] = 0x89;
    Out[pos++] = 0xcf;
    Out[pos++] = 0x4c;
    Out[pos++] = 0x01;
    Out[pos++] = 0xc7;
    Out[pos++] = 0x48;
    Out[pos++] = 0xc7;
    Out[pos++] = 0xc0;
    Out[pos++] = 0x0c;
    Out[pos++] = 0x00;
    Out[pos++] = 0x00;
    Out[pos++] = 0x00;
    Out[pos++] = 0x0f;
    Out[pos++] = 0x05;
    Out[pos++] = 0x4c;
    Out[pos++] = 0x89;
    Out[pos++] = 0xc8;
    Out[pos++] = 0xc3;

    return pos;
}



static const UCHAR g_BuiltinFree[] = {
    0xC3
};

static void LxInstallBuiltins(PEPROCESS TargetProcess, ULONG64 AreaBase, LX_GLOBAL_TABLE *Globals,
                              LX_BUILTIN_STATS *Stats)
{
    ULONG index;
    ULONG64 cursor;

    RtlZeroMemory(Stats, sizeof(LX_BUILTIN_STATS));

    if (TargetProcess == NULL || AreaBase == 0 || Stats == NULL)
    {
        return;
    }

    Stats->AreaBase = AreaBase;
    cursor = AreaBase;

    for (index = 0; index < LX_BUILTIN_COUNT; index++)
    {
        const LX_BUILTIN_DEF *def = &g_Builtins[index];
        ULONG64 address = (cursor + 15ull) & ~15ull;
        NTSTATUS writeStatus;

        if (address + def->Size > AreaBase + LX_BUILTIN_MAX_SIZE)
        {
            Stats->FailCount++;
            break;
        }

        writeStatus = LxWritePicoMemory(TargetProcess, address, def->Code, def->Size);

        Stats->LastStatus = writeStatus;

        if (!NT_SUCCESS(writeStatus))
        {
            Stats->FailCount++;
            continue;
        }

        Stats->Written++;
        Stats->TotalBytes += def->Size;
        LxCopyString(Stats->LastName, def->Name, LX_MAX_SYMBOL_NAME);
        Stats->LastAddress = address;

        if (Globals != NULL)
        {
            if (LxGlobalTableAdd(Globals, def->Name, address, LX_MAX_LIBS, 1, 2))
            {
                Stats->Registered++;
            }
        }

        cursor = address + def->Size;
    }

    {
        UCHAR mallocCode[LX_BUILTIN_MALLOC_MAX];
        ULONG mallocSize;
        ULONG64 brkAddress;
        ULONG64 zeroValue = 0;
        ULONG64 mallocAddress = (cursor + 15ull) & ~15ull;
        NTSTATUS mallocStatus;

        mallocSize = LxBuildMallocCode(0, mallocCode, sizeof(mallocCode));

        if (mallocSize > 0 && mallocAddress + mallocSize <= AreaBase + LX_BUILTIN_MAX_SIZE)
        {
            mallocStatus = LxWritePicoMemory(TargetProcess, mallocAddress, mallocCode, mallocSize);
            Stats->LastStatus = mallocStatus;

            if (NT_SUCCESS(mallocStatus))
            {
                Stats->Written++;
                Stats->TotalBytes += mallocSize;
                LxCopyString(Stats->LastName, "malloc", LX_MAX_SYMBOL_NAME);
                Stats->LastAddress = mallocAddress;

                if (Globals != NULL)
                {
                    if (LxGlobalTableAdd(Globals, "malloc", mallocAddress, LX_MAX_LIBS, 1, 2))
                    {
                        Stats->Registered++;
                    }
                }

                cursor = mallocAddress + mallocSize;
            }
            else
            {
                Stats->FailCount++;
            }
        }

        {
            ULONG64 freeAddress = (cursor + 15ull) & ~15ull;
            NTSTATUS freeStatus;

            freeStatus = LxWritePicoMemory(TargetProcess, freeAddress, g_BuiltinFree, sizeof(g_BuiltinFree));
            Stats->LastStatus = freeStatus;

            if (NT_SUCCESS(freeStatus))
            {
                Stats->Written++;
                Stats->TotalBytes += sizeof(g_BuiltinFree);
                LxCopyString(Stats->LastName, "free", LX_MAX_SYMBOL_NAME);
                Stats->LastAddress = freeAddress;
                cursor = freeAddress + sizeof(g_BuiltinFree);

                if (Globals != NULL)
                {
                    if (LxGlobalTableAdd(Globals, "free", freeAddress, LX_MAX_LIBS, 1, 2))
                    {
                        Stats->Registered++;
                    }
                }
            }
            else
            {
                Stats->FailCount++;
            }
        }

        brkAddress = (cursor + 15ull) & ~15ull;

        {
            NTSTATUS initStatus = LxWritePicoMemory(TargetProcess, brkAddress, &zeroValue, sizeof(zeroValue));

            Stats->LastStatus = initStatus;
            Stats->BrkAddress = brkAddress;
            Stats->BrkInitStatus = (ULONG)initStatus;
        }
    }
}

static ULONG64 LxTryLoadLibraryFile(const char *Name, UCHAR **OutBuffer, ULONG *OutLength, ULONG *OutStatus)
{
    static const char *Prefixes[] = {
        "/lib/x86_64-linux-gnu/",
        "/usr/lib/x86_64-linux-gnu/",
        "/lib64/",
        "/usr/lib64/",
        "/lib/",
        "/usr/lib/"
    };
    CHAR fullPath[192];
    ULONG prefixIndex;
    ULONG nameLength = 0;

    *OutBuffer = NULL;
    *OutLength = 0;
    *OutStatus = 0xC0000001u;

    if (Name == NULL || Name[0] == 0)
    {
        return 0;
    }

    while (Name[nameLength] != 0 && nameLength + 1 < LX_MAX_SYMBOL_NAME)
    {
        nameLength++;
    }

    if (nameLength == 0)
    {
        return 0;
    }

    for (prefixIndex = 0; prefixIndex < RTL_NUMBER_OF(Prefixes); prefixIndex++)
    {
        const char *prefix = Prefixes[prefixIndex];
        ULONG prefixLength = 0;
        ULONG buildIndex;
        WCHAR ntPath[260];
        UNICODE_STRING uniPath;
        OBJECT_ATTRIBUTES attributes;
        IO_STATUS_BLOCK statusBlock;
        HANDLE fileHandle = NULL;
        FILE_STANDARD_INFORMATION fileInfo;
        NTSTATUS status;
        ULONG pathLength;

        while (prefix[prefixLength] != 0)
        {
            prefixLength++;
        }

        if (prefixLength + nameLength + 1 >= RTL_NUMBER_OF(fullPath))
        {
            continue;
        }

        for (buildIndex = 0; buildIndex < prefixLength; buildIndex++)
        {
            fullPath[buildIndex] = prefix[buildIndex];
        }

        for (buildIndex = 0; buildIndex < nameLength; buildIndex++)
        {
            fullPath[prefixLength + buildIndex] = Name[buildIndex];
        }

        fullPath[prefixLength + nameLength] = 0;

        pathLength = LxBuildNtPath(fullPath, ntPath, RTL_NUMBER_OF(ntPath));

        if (pathLength == 0)
        {
            continue;
        }

        RtlInitUnicodeString(&uniPath, ntPath);
        InitializeObjectAttributes(&attributes, &uniPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

        status = ZwOpenFile(&fileHandle, GENERIC_READ | FILE_READ_ATTRIBUTES | SYNCHRONIZE, &attributes,
                            &statusBlock, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT);

        *OutStatus = (ULONG)status;

        if (!NT_SUCCESS(status))
        {
            continue;
        }

        RtlZeroMemory(&fileInfo, sizeof(fileInfo));

        status = ZwQueryInformationFile(fileHandle, &statusBlock, &fileInfo, sizeof(fileInfo),
                                        FileStandardInformation);

        if (!NT_SUCCESS(status) || fileInfo.EndOfFile.QuadPart <= 0 ||
            fileInfo.EndOfFile.QuadPart > (LONGLONG)LX_LIB_IMAGE_MAX)
        {
            *OutStatus = NT_SUCCESS(status) ? 0xC0000023u : (ULONG)status;
            ZwClose(fileHandle);
            continue;
        }

        {
            ULONG length = (ULONG)fileInfo.EndOfFile.QuadPart;
            PVOID buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED, length, 'bilL');

            if (buffer == NULL)
            {
                *OutStatus = 0xC000009Au;
                ZwClose(fileHandle);
                continue;
            }

            status = ZwReadFile(fileHandle, NULL, NULL, NULL, &statusBlock, buffer, length, NULL, NULL);

            ZwClose(fileHandle);
            *OutStatus = (ULONG)status;

            if (!NT_SUCCESS(status))
            {
                ExFreePool(buffer);
                continue;
            }

            *OutBuffer = (UCHAR *)buffer;
            *OutLength = (ULONG)statusBlock.Information;

            return (ULONG64)*OutLength;
        }
    }

    return 0;
}

static void LxLoadNeededLibrariesEx(UCHAR *ImageData, ULONG ImageSize, ULONG64 MinVaddr,
                                      const LX_ELF_DYNAMIC_INFO *Info, PEPROCESS TargetProcess,
                                      LX_LIB_STATS *Stats, LX_GLOBAL_TABLE *Globals);

static ULONG64 LxReadLinuxPathFile(const char *LinuxPath, UCHAR **OutBuffer, ULONG *OutLength,
                                   ULONG *OutStatus)
{
    static const char *Prefixes[] = {
        "/lib/x86_64-linux-gnu/",
        "/usr/lib/x86_64-linux-gnu/",
        "/lib64/",
        "/usr/lib64/",
        "/lib/",
        "/usr/lib/"
    };
    const char *baseName = LinuxPath;
    ULONG prefixIndex;
    ULONG baseLength = 0;
    CHAR candidate[192];

    *OutBuffer = NULL;
    *OutLength = 0;
    *OutStatus = 0xC0000034u;

    if (LinuxPath == NULL || LinuxPath[0] == 0)
    {
        return 0;
    }

    baseName = LinuxPath;
    {
        ULONG scan = 0;
        while (LinuxPath[scan] != 0)
        {
            if (LinuxPath[scan] == '/')
            {
                baseName = LinuxPath + scan + 1;
            }
            scan++;
        }
    }

    while (baseName[baseLength] != 0 && baseLength + 1 < LX_MAX_SYMBOL_NAME)
    {
        baseLength++;
    }

    if (baseLength == 0)
    {
        return 0;
    }

    for (prefixIndex = 0; prefixIndex <= RTL_NUMBER_OF(Prefixes); prefixIndex++)
    {
        const char *direct = LinuxPath;
        const char *prefix = "";
        ULONG prefixLength = 0;
        WCHAR ntPath[260];
        UNICODE_STRING uniPath;
        OBJECT_ATTRIBUTES attributes;
        IO_STATUS_BLOCK statusBlock;
        HANDLE fileHandle = NULL;
        FILE_STANDARD_INFORMATION fileInfo;
        NTSTATUS status;
        ULONG buildIndex;
        ULONG pathLength;

        if (prefixIndex < RTL_NUMBER_OF(Prefixes))
        {
            direct = NULL;
            prefix = Prefixes[prefixIndex];
            while (prefix[prefixLength] != 0)
            {
                prefixLength++;
            }
        }

        if (direct != NULL)
        {
            ULONG total = 0;
            while (direct[total] != 0 && total + 1 < RTL_NUMBER_OF(candidate))
            {
                candidate[total] = direct[total];
                total++;
            }
            candidate[total] = 0;
        }
        else
        {
            if (prefixLength + baseLength + 1 >= RTL_NUMBER_OF(candidate))
            {
                continue;
            }
            for (buildIndex = 0; buildIndex < prefixLength; buildIndex++)
            {
                candidate[buildIndex] = prefix[buildIndex];
            }
            for (buildIndex = 0; buildIndex < baseLength; buildIndex++)
            {
                candidate[prefixLength + buildIndex] = baseName[buildIndex];
            }
            candidate[prefixLength + baseLength] = 0;
        }

        pathLength = LxBuildNtPath(candidate, ntPath, RTL_NUMBER_OF(ntPath));
        if (pathLength == 0)
        {
            continue;
        }

        RtlInitUnicodeString(&uniPath, ntPath);
        InitializeObjectAttributes(&attributes, &uniPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
        status = ZwOpenFile(&fileHandle, GENERIC_READ | FILE_READ_ATTRIBUTES | SYNCHRONIZE, &attributes,
                            &statusBlock, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT);
        *OutStatus = (ULONG)status;
        if (!NT_SUCCESS(status))
        {
            continue;
        }

        RtlZeroMemory(&fileInfo, sizeof(fileInfo));
        status = ZwQueryInformationFile(fileHandle, &statusBlock, &fileInfo, sizeof(fileInfo),
                                        FileStandardInformation);
        if (!NT_SUCCESS(status) || fileInfo.EndOfFile.QuadPart <= 0 ||
            fileInfo.EndOfFile.QuadPart > (LONGLONG)LX_LIB_IMAGE_MAX)
        {
            *OutStatus = NT_SUCCESS(status) ? 0xC0000023u : (ULONG)status;
            ZwClose(fileHandle);
            continue;
        }
        {
            ULONG length = (ULONG)fileInfo.EndOfFile.QuadPart;
            PVOID buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED, length, 'inpL');
            if (buffer == NULL)
            {
                *OutStatus = 0xC000009Au;
                ZwClose(fileHandle);
                continue;
            }
            RtlZeroMemory(buffer, length);
            status = ZwReadFile(fileHandle, NULL, NULL, NULL, &statusBlock, buffer, length, NULL, NULL);
            ZwClose(fileHandle);
            *OutStatus = (ULONG)status;
            if (!NT_SUCCESS(status))
            {
                ExFreePoolWithTag(buffer, 'inpL');
                continue;
            }
            *OutBuffer = (UCHAR *)buffer;
            *OutLength = length;
            return (ULONG64)length;
        }
    }

    return 0;
}

static ULONG64 LxLoadInterpreterImage(const char *LinuxPath, PEPROCESS TargetProcess)
{
    UCHAR *fileBuffer = NULL;
    ULONG fileLength = 0;
    ULONG openStatus = 0;
    ULONG phoff;
    USHORT phnum;
    USHORT phentsize;
    ULONG64 minVaddr = 0xFFFFFFFFFFFFFFFFull;
    ULONG64 maxEnd = 0;
    ULONG64 imageSize;
    ULONG64 baseAddress = LX_INTERP_BASE;
    ULONG64 entryValue;
    ULONG phdrIndex;
    HANDLE sectionHandle = NULL;
    OBJECT_ATTRIBUTES sectionAttributes;
    LARGE_INTEGER sectionSize;
    PVOID viewBase = NULL;
    SIZE_T viewSize = 0;
    NTSTATUS status;
    ULONG copiedTotal = 0;

    g_InterpLoadStatus = 0xFFFFFFFFu;
    g_InterpBaseProbe = 0;

    if (LxReadLinuxPathFile(LinuxPath, &fileBuffer, &fileLength, &openStatus) == 0 || fileBuffer == NULL)
    {
        g_InterpLoadStatus = openStatus != 0 ? openStatus : 0xC0000034u;
        return 0;
    }

    if (fileLength < 64 || fileBuffer[0] != 0x7F || fileBuffer[1] != 'E' ||
        fileBuffer[2] != 'L' || fileBuffer[3] != 'F')
    {
        g_InterpLoadStatus = 0xC000007Bu;
        ExFreePoolWithTag(fileBuffer, 'inpL');
        return 0;
    }

    phoff = *(ULONG *)(fileBuffer + 32);
    phentsize = *(USHORT *)(fileBuffer + 54);
    phnum = *(USHORT *)(fileBuffer + 56);
    entryValue = *(ULONG64 *)(fileBuffer + 24);

    if (phentsize < 56 || phnum == 0 || phoff + (ULONG64)phnum * phentsize > fileLength)
    {
        g_InterpLoadStatus = 0xC000000Du;
        ExFreePoolWithTag(fileBuffer, 'inpL');
        return 0;
    }

    for (phdrIndex = 0; phdrIndex < phnum && phdrIndex < 64; phdrIndex++)
    {
        const UCHAR *phdr = fileBuffer + phoff + (ULONG64)phdrIndex * phentsize;
        ULONG pType = *(ULONG *)(phdr + 0);
        ULONG64 pVaddr = *(ULONG64 *)(phdr + 16);
        ULONG64 pMemsz = *(ULONG64 *)(phdr + 40);

        if (pType != LX_PT_LOAD)
        {
            continue;
        }
        if ((pVaddr & ~0xFFFull) < minVaddr)
        {
            minVaddr = pVaddr & ~0xFFFull;
        }
        if (((pVaddr + pMemsz) + 0xFFFull) > maxEnd)
        {
            maxEnd = ((pVaddr + pMemsz) + 0xFFFull) & ~0xFFFull;
        }
    }

    if (minVaddr == 0xFFFFFFFFFFFFFFFFull || maxEnd <= minVaddr)
    {
        g_InterpLoadStatus = 0xC000000Du;
        ExFreePoolWithTag(fileBuffer, 'inpL');
        return 0;
    }

    imageSize = maxEnd - minVaddr;
    sectionSize.QuadPart = (LONGLONG)imageSize + 0x200000ll;
    InitializeObjectAttributes(&sectionAttributes, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);

    status = ZwCreateSection(&sectionHandle, SECTION_ALL_ACCESS, &sectionAttributes, &sectionSize,
                             PAGE_EXECUTE_READWRITE, SEC_COMMIT, NULL);
    g_InterpLoadStatus = (ULONG)status;
    if (!NT_SUCCESS(status))
    {
        ExFreePoolWithTag(fileBuffer, 'inpL');
        return 0;
    }

    viewBase = (PVOID)(ULONG_PTR)baseAddress;
    viewSize = 0;
    status = ZwMapViewOfSection(sectionHandle, (HANDLE)g_LastPicoHandle, &viewBase, 0, 0, NULL, &viewSize,
                                ViewUnmap, 0, PAGE_EXECUTE_READWRITE);
    g_InterpLoadStatus = (ULONG)status;
    ZwClose(sectionHandle);
    if (!NT_SUCCESS(status))
    {
        ExFreePoolWithTag(fileBuffer, 'inpL');
        return 0;
    }

    baseAddress = (ULONG64)(ULONG_PTR)viewBase;
    g_InterpBaseProbe = baseAddress;

    for (phdrIndex = 0; phdrIndex < phnum && phdrIndex < 64; phdrIndex++)
    {
        const UCHAR *phdr = fileBuffer + phoff + (ULONG64)phdrIndex * phentsize;
        ULONG pType = *(ULONG *)(phdr + 0);
        ULONG64 pOffset;
        ULONG64 pVaddr;
        ULONG64 pFilesz;
        ULONG64 destAddress;
        SIZE_T copied = 0;
        NTSTATUS copyStatus;

        if (pType != LX_PT_LOAD)
        {
            continue;
        }
        pOffset = *(ULONG64 *)(phdr + 8);
        pVaddr = *(ULONG64 *)(phdr + 16);
        pFilesz = *(ULONG64 *)(phdr + 32);
        if (pFilesz == 0 || pOffset + pFilesz > fileLength)
        {
            continue;
        }
        destAddress = baseAddress + (pVaddr - minVaddr);
        copyStatus = MmCopyVirtualMemory(PsGetCurrentProcess(), fileBuffer + pOffset, TargetProcess,
                                         (PVOID)(ULONG_PTR)destAddress, (SIZE_T)pFilesz, KernelMode, &copied);
        if (!NT_SUCCESS(copyStatus))
        {
            g_InterpLoadStatus = (ULONG)copyStatus;
            ExFreePoolWithTag(fileBuffer, 'inpL');
            return 0;
        }
        copiedTotal += (ULONG)pFilesz;
    }

    {
        ULONG64 dynVaddr = 0;
        ULONG64 dynSize = 0;
        for (phdrIndex = 0; phdrIndex < phnum && phdrIndex < 64; phdrIndex++)
        {
            const UCHAR *phdr = fileBuffer + phoff + (ULONG64)phdrIndex * phentsize;
            if (*(ULONG *)(phdr + 0) == LX_PT_DYNAMIC)
            {
                dynVaddr = *(ULONG64 *)(phdr + 16);
                dynSize = *(ULONG64 *)(phdr + 32);
                break;
            }
        }
        if (dynVaddr != 0 && dynSize >= 16)
        {
            ULONG64 relaVaddr = 0;
            ULONG64 relaSize = 0;
            ULONG64 relrVaddr = 0;
            ULONG64 relrSize = 0;
            ULONG64 dynOffset = dynVaddr - minVaddr;
            ULONG dynIndex;
            for (dynIndex = 0; dynIndex + 16 <= dynSize && dynOffset + dynIndex + 16 <= fileLength; dynIndex += 16)
            {
                LONG64 tag = *(LONG64 *)(fileBuffer + dynOffset + dynIndex);
                ULONG64 val = *(ULONG64 *)(fileBuffer + dynOffset + dynIndex + 8);
                if (tag == 0)
                {
                    break;
                }
                if (tag == 7)
                {
                    relaVaddr = val;
                }
                else if (tag == 8)
                {
                    relaSize = val;
                }
                else if (tag == 36)
                {
                    relrVaddr = val;
                }
                else if (tag == 35)
                {
                    relrSize = val;
                }
            }
            g_InterpRelaCount = (ULONG)(relaSize / 24);
            g_InterpRelrCount = (ULONG)(relrSize / 8);
            if (relaVaddr != 0 && relaSize != 0 && relaVaddr >= minVaddr)
            {
                ULONG64 relaOffset = relaVaddr - minVaddr;
                ULONG64 relaIndex;
                for (relaIndex = 0; relaIndex < relaSize / 24; relaIndex++)
                {
                    ULONG64 off = relaOffset + relaIndex * 24;
                    ULONG64 relaOffsetValue;
                    ULONG64 relaInfo;
                    LONG64 relaAddend;
                    ULONG relaType;
                    ULONG64 dest;
                    ULONG64 value;
                    SIZE_T written = 0;
                    if (off + 24 > fileLength)
                    {
                        break;
                    }
                    relaOffsetValue = *(ULONG64 *)(fileBuffer + off);
                    relaInfo = *(ULONG64 *)(fileBuffer + off + 8);
                    relaAddend = *(LONG64 *)(fileBuffer + off + 16);
                    relaType = (ULONG)(relaInfo & 0xFFFFFFFFull);
                    if (relaType != LX_R_X86_64_RELATIVE && relaType != LX_R_X86_64_IRELATIVE)
                    {
                        continue;
                    }
                    dest = baseAddress + relaOffsetValue;
                    value = baseAddress + (ULONG64)relaAddend;
                    if (NT_SUCCESS(MmCopyVirtualMemory(PsGetCurrentProcess(), &value, TargetProcess,
                                                       (PVOID)(ULONG_PTR)dest, sizeof(value), KernelMode, &written)))
                    {
                        g_InterpRelaApplied++;
                    }
                }
            }
            if (relrVaddr != 0 && relrSize != 0 && relrVaddr >= minVaddr)
            {
                ULONG64 relrOffset = relrVaddr - minVaddr;
                ULONG64 relrIndex = 0;
                ULONG64 where = 0;
                while (relrIndex < relrSize / 8)
                {
                    ULONG64 off = relrOffset + relrIndex * 8;
                    ULONG64 entry;
                    if (off + 8 > fileLength)
                    {
                        break;
                    }
                    entry = *(ULONG64 *)(fileBuffer + off);
                    relrIndex++;
                    if ((entry & 1) == 0)
                    {
                        ULONG64 dest = baseAddress + entry;
                        ULONG64 value = baseAddress + entry;
                        SIZE_T written = 0;
                        if (NT_SUCCESS(MmCopyVirtualMemory(PsGetCurrentProcess(), &value, TargetProcess,
                                                           (PVOID)(ULONG_PTR)dest, sizeof(value), KernelMode, &written)))
                        {
                            g_InterpRelrApplied++;
                        }
                        where = entry + 8;
                    }
                    else
                    {
                        ULONG64 bitmap = entry >> 1;
                        ULONG bit;
                        for (bit = 0; bit < 63; bit++)
                        {
                            if ((bitmap & (1ull << bit)) != 0)
                            {
                                ULONG64 dest = baseAddress + where + (ULONG64)bit * 8;
                                ULONG64 value = baseAddress + where + (ULONG64)bit * 8;
                                SIZE_T written = 0;
                                if (NT_SUCCESS(MmCopyVirtualMemory(PsGetCurrentProcess(), &value, TargetProcess,
                                                                   (PVOID)(ULONG_PTR)dest, sizeof(value),
                                                                   KernelMode, &written)))
                                {
                                    g_InterpRelrApplied++;
                                }
                            }
                        }
                        where += 63 * 8;
                    }
                }
            }
        }
    }
    g_LdsoBase = baseAddress;
    g_LdsoEntry = baseAddress + entryValue;
    g_InterpLoadStatus = 0;
    ExFreePoolWithTag(fileBuffer, 'inpL');
    return baseAddress;
}

static ULONG64 LxLoadSharedLibrary(const char *Name, PEPROCESS TargetProcess, ULONG LibIndex,
                                   LX_LIB_ENTRY *Entry, LX_LIB_STATS *Stats, LX_GLOBAL_TABLE *Globals)
{
    UCHAR *fileBuffer = NULL;
    ULONG fileLength = 0;
    ULONG openStatus = 0;
    ULONG64 baseAddress;
    ULONG64 minVaddr = 0xFFFFFFFFFFFFFFFFull;
    ULONG64 maxEnd = 0;
    ULONG phdrIndex;
    HANDLE sectionHandle = NULL;
    OBJECT_ATTRIBUTES sectionAttributes;
    LARGE_INTEGER sectionSize;
    PVOID viewBase;
    SIZE_T viewSize = 0;
    NTSTATUS status;
    ULONG copiedName;

    RtlZeroMemory(Entry, sizeof(LX_LIB_ENTRY));
    g_LibStage = 1;

    for (copiedName = 0; copiedName + 1 < LX_MAX_SYMBOL_NAME && Name[copiedName] != 0; copiedName++)
    {
        Entry->Name[copiedName] = Name[copiedName];
    }

    Entry->Index = LibIndex;
    Entry->Used = 1;

    Stats->Attempted++;

    g_LibStage = 2;
    if (g_LibStopBeforeOpen != 0)
    {
        Stats->Failed++;
        Stats->LastStatus = 0xC0000001u;
        return 0;
    }
    if (LxTryLoadLibraryFile(Name, &fileBuffer, &fileLength, &openStatus) == 0 || fileBuffer == NULL)
    {
        Entry->LoadStatus = openStatus == 0 ? 0xC0000001u : openStatus;
        Stats->Failed++;
        Stats->LastStatus = Entry->LoadStatus;
        Stats->PathResolveFail++;
        return 0;
    }

    if (fileLength < sizeof(LX_ELF_LOAD) || fileLength < 64)
    {
        Entry->LoadStatus = 0xC000000Du;
        Stats->Failed++;
        Stats->LastStatus = Entry->LoadStatus;
        ExFreePool(fileBuffer);
        return 0;
    }

    if (fileBuffer[0] != 0x7F || fileBuffer[1] != 'E' || fileBuffer[2] != 'L' || fileBuffer[3] != 'F')
    {
        Entry->LoadStatus = 0xC000007Bu;
        Stats->Failed++;
        Stats->LastStatus = Entry->LoadStatus;
        ExFreePool(fileBuffer);
        return 0;
    }

    {
        ULONG64 phoff = *(ULONG64 *)(fileBuffer + 32);
        USHORT phnum = *(USHORT *)(fileBuffer + 56);
        USHORT phentsize = *(USHORT *)(fileBuffer + 54);

        Entry->PhdrCount = phnum;
        if (g_LdsoReadProbe == 0)
        {
            Entry->EntryOffset = *(ULONG64 *)(fileBuffer + 24);
        }
        Entry->PhdrEntrySize = phentsize;

        if (phoff + (ULONG64)phnum * phentsize > fileLength || phentsize < 56 || phnum == 0)
        {
            Entry->LoadStatus = 0xC000000Du;
            Stats->Failed++;
            Stats->LastStatus = Entry->LoadStatus;
            ExFreePool(fileBuffer);
            return 0;
        }

        for (phdrIndex = 0; phdrIndex < phnum && phdrIndex < 64; phdrIndex++)
        {
            const UCHAR *phdr = fileBuffer + phoff + (ULONG64)phdrIndex * phentsize;
            ULONG pType = *(ULONG *)(phdr + 0);
            ULONG64 pVaddr = *(ULONG64 *)(phdr + 16);
            ULONG64 pMemsz = *(ULONG64 *)(phdr + 40);

            if (pType != LX_PT_LOAD)
            {
                continue;
            }

            if ((pVaddr & ~0xFFFull) < minVaddr)
            {
                minVaddr = pVaddr & ~0xFFFull;
            }

            if (((pVaddr + pMemsz) + 0xFFFull) > maxEnd)
            {
                maxEnd = ((pVaddr + pMemsz) + 0xFFFull) & ~0xFFFull;
            }
        }

        if (minVaddr == 0xFFFFFFFFFFFFFFFFull || maxEnd <= minVaddr)
        {
            Entry->LoadStatus = 0xC000000Du;
            Stats->Failed++;
            Stats->LastStatus = Entry->LoadStatus;
            ExFreePool(fileBuffer);
            return 0;
        }

        Entry->ImageSize = maxEnd - minVaddr;

        {
            const UCHAR *firstLoad = NULL;
            ULONG scanIndex;

            for (scanIndex = 0; scanIndex < phnum && scanIndex < 64; scanIndex++)
            {
                const UCHAR *phdr = fileBuffer + phoff + (ULONG64)scanIndex * phentsize;

                if (*(ULONG *)(phdr + 0) == LX_PT_LOAD)
                {
                    firstLoad = phdr;
                    break;
                }
            }

            if (firstLoad != NULL)
            {
                ULONG64 firstOffset = *(ULONG64 *)(firstLoad + 8);
                Entry->PhdrAddress = minVaddr + (phoff - firstOffset);
            }
        }
    }

    g_LibStage = 3;
    baseAddress = 0x10000000ull + (ULONG64)LibIndex * LX_LIB_BASE_STEP;
    Entry->BaseAddress = baseAddress;

    sectionSize.QuadPart = (LONGLONG)((Entry->ImageSize + 0xFFFull) & ~0xFFFull);
    InitializeObjectAttributes(&sectionAttributes, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);

    status = ZwCreateSection(&sectionHandle, SECTION_ALL_ACCESS, &sectionAttributes, &sectionSize,
                             PAGE_EXECUTE_READWRITE, SEC_COMMIT, NULL);

    Entry->LoadStatus = (ULONG)status;

    if (!NT_SUCCESS(status))
    {
        Stats->Failed++;
        Stats->LastStatus = Entry->LoadStatus;
        ExFreePool(fileBuffer);
        return 0;
    }

    g_LibStage = 4;
    viewBase = (PVOID)(ULONG_PTR)baseAddress;
    viewSize = 0;

    status = ZwMapViewOfSection(sectionHandle, (HANDLE)g_LastPicoHandle, &viewBase, 0, 0, NULL, &viewSize,
                                ViewUnmap, 0, PAGE_EXECUTE_READWRITE);

    ZwClose(sectionHandle);

    Entry->LoadStatus = (ULONG)status;

    if (!NT_SUCCESS(status))
    {
        Stats->Failed++;
        Stats->LastStatus = Entry->LoadStatus;
        ExFreePool(fileBuffer);
        return 0;
    }

    Entry->BaseAddress = (ULONG64)(ULONG_PTR)viewBase;
    g_LibStage = 5;
    if (g_LibStopAfterMap != 0)
    {
        Entry->LoadStatus = 0;
        Stats->Loaded++;
        ExFreePool(fileBuffer);
        return Entry->BaseAddress;
    }
    {
        ULONG64 phoff = *(ULONG64 *)(fileBuffer + 32);
        USHORT phnum = *(USHORT *)(fileBuffer + 56);
        USHORT phentsize = *(USHORT *)(fileBuffer + 54);
        ULONG segIndex;

        for (segIndex = 0; segIndex < phnum && segIndex < 64; segIndex++)
        {
            const UCHAR *phdr = fileBuffer + phoff + (ULONG64)segIndex * phentsize;
            ULONG pType = *(ULONG *)(phdr + 0);
            ULONG64 pOffset;
            ULONG64 pVaddr;
            ULONG64 pFilesz;
            ULONG64 destAddress;
            SIZE_T copied = 0;
            NTSTATUS copyStatus;

            if (pType != LX_PT_LOAD)
            {
                continue;
            }

            pOffset = *(ULONG64 *)(phdr + 8);
            pVaddr = *(ULONG64 *)(phdr + 16);
            pFilesz = *(ULONG64 *)(phdr + 32);

            if (pFilesz == 0 || pOffset + pFilesz > fileLength)
            {
                continue;
            }

            destAddress = Entry->BaseAddress + (pVaddr - minVaddr);

            copyStatus = MmCopyVirtualMemory(PsGetCurrentProcess(), fileBuffer + pOffset, TargetProcess,
                                             (PVOID)(ULONG_PTR)destAddress, (SIZE_T)pFilesz, KernelMode, &copied);

            if (!NT_SUCCESS(copyStatus))
            {
                Entry->LoadStatus = (ULONG)copyStatus;
                Stats->Failed++;
                Stats->LastStatus = Entry->LoadStatus;
                ExFreePool(fileBuffer);
                return 0;
            }
        }
    }

    {
        LX_ELF_LOAD libLoad;

        RtlZeroMemory(&libLoad, sizeof(libLoad));
        libLoad.ImageSize = Entry->ImageSize;
        libLoad.MinVaddr = minVaddr;
        libLoad.DataSize = fileLength;
        libLoad.PhdrAddress = Entry->PhdrAddress;
        libLoad.PhdrCount = Entry->PhdrCount;
        libLoad.PhdrEntrySize = Entry->PhdrEntrySize;
        libLoad.SegmentCount = 1;

        {
            LX_ELF_DYNAMIC_INFO libDynamic;

            LxParseElfDynamic(fileBuffer, fileLength, &libLoad, &libDynamic);

            Entry->HasDynamic = libDynamic.HasDynamic;
            Entry->DynamicOffset = libDynamic.DynamicOffset;
            Entry->DynamicSize = libDynamic.DynamicSize;
            Entry->StrTabVaddr = libDynamic.StrTabVaddr;
            Entry->TlsVaddr = libDynamic.TlsVaddr;
            Entry->TlsFileSize = libDynamic.TlsFileSize;
            Entry->TlsMemSize = libDynamic.TlsMemSize;
            Entry->InitArrayVaddr = libDynamic.InitArrayVaddr;
            Entry->InitArrayCount = (ULONG)(libDynamic.InitArraySize / 8);
            if (Entry->InitArrayCount > 32)
            {
                Entry->InitArrayCount = 32;
            }
            Entry->SymTabVaddr = libDynamic.SymTabVaddr;
            Entry->NeededCount = libDynamic.NeededCount;
            Entry->RelaCount = libDynamic.RelaCount;

            for (phdrIndex = 0; phdrIndex < libDynamic.NeededCount && phdrIndex < LX_MAX_NEEDED; phdrIndex++)
            {
                Entry->NeededOffsets[phdrIndex] = libDynamic.NeededOffsets[phdrIndex];
            }

            if (libDynamic.SymTabVaddr != 0 && libDynamic.StrTabVaddr != 0)
            {
                ULONG64 symTabOffset = libDynamic.SymTabVaddr - minVaddr;
                ULONG64 strTabOffset = libDynamic.StrTabVaddr - minVaddr;
                ULONG symWalk;

                ULONG symLimit = LX_MAX_LIB_SYMBOLS;

                if (libDynamic.SymCountFromHash > 0 && libDynamic.SymCountFromHash < symLimit)
                {
                    symLimit = (ULONG)libDynamic.SymCountFromHash;
                }

                for (symWalk = 1; symWalk < symLimit; symWalk++)
                {
                    ULONG64 symEntryOffset = symTabOffset + (ULONG64)symWalk * sizeof(LX_ELF_SYM);
                    LX_ELF_SYM sym;
                    ULONG64 nameOffset;
                    ULONG charIndex;

                    if (symEntryOffset + sizeof(LX_ELF_SYM) > fileLength)
                    {
                        break;
                    }

                    RtlCopyMemory(&sym, fileBuffer + symEntryOffset, sizeof(LX_ELF_SYM));
                    if (symWalk == 1)
                    {
                        Entry->FirstSymValue = sym.Value;
                    }

                    if (sym.NameOffset == 0)
                    {
                        continue;
                    }

                    nameOffset = strTabOffset + sym.NameOffset;

                    if (nameOffset >= fileLength)
                    {
                        continue;
                    }

                    {
                        CHAR symbolName[LX_MAX_SYMBOL_NAME];
                        ULONG nameCharIndex;
                        ULONG64 symbolAddress;

                        RtlZeroMemory(symbolName, sizeof(symbolName));

                        for (nameCharIndex = 0; nameCharIndex + 1 < LX_MAX_SYMBOL_NAME; nameCharIndex++)
                        {
                            ULONG64 pos = nameOffset + nameCharIndex;

                            if (pos >= fileLength || fileBuffer[pos] == 0)
                            {
                                break;
                            }

                            symbolName[nameCharIndex] = (CHAR)fileBuffer[pos];
                        }

                        symbolName[LX_MAX_SYMBOL_NAME - 1] = 0;

                        if (symWalk == 1)
                        {
                            LxCopyString(Entry->FirstSymbol, symbolName, LX_MAX_SYMBOL_NAME);
                        }

                        symbolAddress = 0;

                        if (sym.Value != 0)
                        {
                            symbolAddress = Entry->BaseAddress + sym.Value;
                        }

                        if (symbolAddress == 0 && sym.NameOffset != 0)
                        {
                            symbolAddress = Entry->BaseAddress;
                        }

                        if (Globals != NULL && symbolName[0] != 0 && symbolAddress != 0)
                        {
                            LxGlobalTableAdd(Globals, symbolName, symbolAddress, LibIndex, 1, 1);
                        }
                    }

                    UNREFERENCED_PARAMETER(charIndex);
                    Entry->SymCount++;
                    Stats->TotalSymbols++;
                }
            }
            if (libDynamic.HasDynamic && libDynamic.RelaSize > 0 && libDynamic.RelaVaddr != 0)
            {
                ULONG64 relaOffset = libDynamic.RelaVaddr - minVaddr;
                ULONG relaCount = (ULONG)(libDynamic.RelaSize / sizeof(LX_ELF_RELA));
                ULONG relaIndex;

                if (relaCount > LX_MAX_RELOCATIONS)
                {
                    relaCount = LX_MAX_RELOCATIONS;
                }

                for (relaIndex = 0; relaIndex < relaCount; relaIndex++)
                {
                    ULONG64 entryOffset = relaOffset + (ULONG64)relaIndex * sizeof(LX_ELF_RELA);
                    LX_ELF_RELA rela;
                    ULONG relocType;
                    ULONG64 destAddress;
                    ULONG64 newValue;
                    SIZE_T written = 0;

                    if (entryOffset + sizeof(LX_ELF_RELA) > fileLength)
                    {
                        break;
                    }

                    RtlCopyMemory(&rela, fileBuffer + entryOffset, sizeof(LX_ELF_RELA));

                    relocType = (ULONG)(rela.Info & 0xFFFFFFFFull);
                    if (relocType == LX_R_X86_64_TPOFF64)
                    {
                        if (Entry->TpoffCount < 64)
                        {
                            Entry->TpoffOffsets[Entry->TpoffCount] = rela.Offset;
                            Entry->TpoffCount++;
                        }
                        continue;
                    }
                    if (relocType == LX_R_X86_64_RELATIVE)
                    {
                        destAddress = Entry->BaseAddress + rela.Offset;
                        newValue = Entry->BaseAddress + (ULONG64)rela.Addend;
                    }
                    else if (relocType == LX_R_X86_64_IRELATIVE && g_LdsoReadProbe == 0)
                    {
                        destAddress = Entry->BaseAddress + rela.Offset;
                        newValue = Entry->BaseAddress + (ULONG64)rela.Addend;
                    }
                    else if (relocType == LX_R_X86_64_IRELATIVE)
                    {
                        destAddress = Entry->BaseAddress + rela.Offset;
                        newValue = Entry->BaseAddress + (ULONG64)rela.Addend;
                    }
                    else if (relocType == LX_R_X86_64_JUMP_SLOT || relocType == LX_R_X86_64_GLOB_DAT)
                    {
                        ULONG64 symIndex = rela.Info >> 32;
                        ULONG64 symOffset;
                        LX_ELF_SYM sym;
                        CHAR symName[LX_MAX_SYMBOL_NAME];
                        ULONG ci;
                        ULONG64 nameOffset;
                        ULONG64 target = 0;
                        if (libDynamic.SymTabVaddr == 0 || libDynamic.StrTabVaddr == 0)
                        {
                            continue;
                        }
                        symOffset = (libDynamic.SymTabVaddr - minVaddr) + symIndex * sizeof(LX_ELF_SYM);
                        if (symOffset + sizeof(LX_ELF_SYM) > fileLength)
                        {
                            continue;
                        }
                        RtlCopyMemory(&sym, fileBuffer + symOffset, sizeof(LX_ELF_SYM));
                        if (sym.NameOffset == 0)
                        {
                            continue;
                        }
                        nameOffset = (libDynamic.StrTabVaddr - minVaddr) + sym.NameOffset;
                        if (nameOffset >= fileLength)
                        {
                            continue;
                        }
                        RtlZeroMemory(symName, sizeof(symName));
                        for (ci = 0; ci + 1 < LX_MAX_SYMBOL_NAME; ci++)
                        {
                            if (nameOffset + ci >= fileLength)
                            {
                                break;
                            }
                            symName[ci] = (CHAR)fileBuffer[nameOffset + ci];
                            if (symName[ci] == 0)
                            {
                                break;
                            }
                        }
                        if (Globals != NULL && symName[0] != 0)
                        {
                            target = LxGlobalTableLookup(Globals, symName, NULL);
                        }
                        if (target == 0)
                        {
                            Stats->NameResolveFail++;
                            continue;
                        }
                        destAddress = Entry->BaseAddress + rela.Offset;
                        newValue = target;
                    }
                    else
                    {
                        continue;
                    }

                    if (NT_SUCCESS(MmCopyVirtualMemory(PsGetCurrentProcess(), &newValue, TargetProcess,
                                                       (PVOID)(ULONG_PTR)destAddress, sizeof(newValue),
                                                       KernelMode, &written)))
                    {
                        Entry->RelaApplied++;
                        Stats->TotalRelocs++;
                    }
                }
            }

            /* DT_RELR：打包相对重定位（glibc 2.36+，无 RELATIVE 条目） */
            Entry->RelrCount = 0;
            if (libDynamic.HasDynamic && libDynamic.RelrSize > 0 && libDynamic.RelrVaddr != 0)
            {
                Entry->RelrCount = (ULONG)(libDynamic.RelrSize / 8);
            }
            if (libDynamic.HasDynamic && libDynamic.RelrSize > 0 && libDynamic.RelrVaddr != 0 &&
                libDynamic.RelrVaddr >= minVaddr)
            {
                ULONG64 relrOffset = libDynamic.RelrVaddr - minVaddr;
                ULONG64 relrCount = libDynamic.RelrSize / 8;
                ULONG64 relrIndex = 0;
                ULONG64 where = 0;
                if (relrCount > 65536)
                {
                    relrCount = 65536;
                }
                while (relrIndex < relrCount)
                {
                    ULONG64 entOff = relrOffset + relrIndex * 8;
                    ULONG64 entry;
                    if (entOff + 8 > fileLength)
                    {
                        break;
                    }
                    RtlCopyMemory(&entry, fileBuffer + entOff, 8);
                    relrIndex++;
                    if ((entry & 1) == 0)
                    {
                        /* 偶数项：直接是一个地址 */
                        ULONG64 destAddress = Entry->BaseAddress + entry;
                        ULONG64 newValue = Entry->BaseAddress + entry;
                        SIZE_T written = 0;
                        if (NT_SUCCESS(MmCopyVirtualMemory(PsGetCurrentProcess(), &newValue, TargetProcess,
                                                           (PVOID)(ULONG_PTR)destAddress, sizeof(newValue),
                                                           KernelMode, &written)))
                        {
                            Entry->RelaApplied++;
                            Stats->TotalRelocs++;
                        }
                        where = entry + 8;
                    }
                    else
                    {
                        /* 奇数项：位图，bit i 表示 where + i*8 处需重定位 */
                        ULONG bit;
                        ULONG64 bitmap = entry >> 1;
                        for (bit = 0; bit < 63; bit++)
                        {
                            if ((bitmap & (1ull << bit)) != 0)
                            {
                                ULONG64 target = where + (ULONG64)bit * 8;
                                ULONG64 destAddress = Entry->BaseAddress + target;
                                ULONG64 newValue = Entry->BaseAddress + target;
                                SIZE_T written = 0;
                                if (NT_SUCCESS(MmCopyVirtualMemory(PsGetCurrentProcess(), &newValue, TargetProcess,
                                                                   (PVOID)(ULONG_PTR)destAddress, sizeof(newValue),
                                                                   KernelMode, &written)))
                                {
                                    Entry->RelaApplied++;
                                    Stats->TotalRelocs++;
                                }
                            }
                        }
                        where += 63 * 8;
                    }
                }
            }

                    }
    }

    Entry->LoadStatus = 0;
    Stats->Loaded++;
    {
        ULONG64 gotProbe = 0;
        SIZE_T gotProbeRead = 0;
        if (NT_SUCCESS(MmCopyVirtualMemory(TargetProcess, (PVOID)(ULONG_PTR)(Entry->BaseAddress + 0x12C0),
                                           PsGetCurrentProcess(), &gotProbe, sizeof(gotProbe), KernelMode, &gotProbeRead)))
        {
            Entry->GotProbe = gotProbe;
        }
    }
    Stats->LastStatus = 0;

    ExFreePool(fileBuffer);

    /* 递归加载本库依赖的库（库依赖库） */
    if (Entry->NeededCount > 0)
    {
        LX_ELF_DYNAMIC_INFO nestedInfo;
        RtlZeroMemory(&nestedInfo, sizeof(nestedInfo));
        nestedInfo.HasDynamic = Entry->HasDynamic;
        nestedInfo.StrTabVaddr = Entry->BaseAddress + Entry->StrTabVaddr;
        nestedInfo.NeededCount = Entry->NeededCount;
        {
            ULONG ni;
            for (ni = 0; ni < Entry->NeededCount && ni < LX_MAX_NEEDED; ni++)
            {
                nestedInfo.NeededOffsets[ni] = Entry->NeededOffsets[ni];
            }
        }
        LxLoadNeededLibrariesEx(NULL, 0, minVaddr, &nestedInfo, TargetProcess, Stats, Globals);
    }

    return Entry->BaseAddress;
}

static void LxLoadNeededLibrariesEx(UCHAR *ImageData, ULONG ImageSize, ULONG64 MinVaddr,
                                      const LX_ELF_DYNAMIC_INFO *Info, PEPROCESS TargetProcess,
                                      LX_LIB_STATS *Stats, LX_GLOBAL_TABLE *Globals)
{
    ULONG neededIndex;
    if (Info == NULL || TargetProcess == NULL || Info->NeededCount == 0 || Info->StrTabVaddr == 0)
    {
        return;
    }
    for (neededIndex = 0; neededIndex < Info->NeededCount && neededIndex < LX_MAX_NEEDED; neededIndex++)
    {
        ULONG64 nameOffset = Info->StrTabVaddr + Info->NeededOffsets[neededIndex];
        ULONG64 strOffset = nameOffset - MinVaddr;
        CHAR libName[LX_MAX_SYMBOL_NAME];
        ULONG ci;
        ULONG slot;
        BOOLEAN already = FALSE;
        if (Info->StrTabVaddr < MinVaddr)
        {
            continue;
        }
        if (ImageSize != 0 && strOffset >= ImageSize)
        {
            continue;
        }
        /* 读名字：优先从已映射的目标进程内存读取（递归时 ImageData 为 NULL） */
        RtlZeroMemory(libName, sizeof(libName));
        if (ImageData != NULL && ImageSize != 0)
        {
            ULONG k;
            for (k = 0; k + 1 < LX_MAX_SYMBOL_NAME && (strOffset + k) < ImageSize; k++)
            {
                libName[k] = (CHAR)ImageData[strOffset + k];
                if (libName[k] == 0)
                {
                    break;
                }
            }
            libName[LX_MAX_SYMBOL_NAME - 1] = 0;
        }
        else
        {
            SIZE_T rd = 0;
            if (!NT_SUCCESS(MmCopyVirtualMemory(TargetProcess, (PVOID)(ULONG_PTR)nameOffset,
                                                PsGetCurrentProcess(), libName, LX_MAX_SYMBOL_NAME - 1,
                                                KernelMode, &rd)))
            {
                continue;
            }
            libName[LX_MAX_SYMBOL_NAME - 1] = 0;
        }
        if (libName[0] == 0)
        {
            continue;
        }
        for (ci = 0; ci + 1 < LX_MAX_SYMBOL_NAME && libName[ci] != 0; ci++)
        {
        }
        libName[ci] = 0;
        /* 已加载过？ */
        for (slot = 0; slot < Stats->Loaded && slot < LX_MAX_LIBS; slot++)
        {
            const CHAR *a = Stats->Libs[slot].Name;
            const CHAR *b = libName;
            BOOLEAN same = TRUE;
            while (*a != 0 || *b != 0)
            {
                if (*a != *b)
                {
                    same = FALSE;
                    break;
                }
                a++;
                b++;
            }
            if (same && Stats->Libs[slot].Name[0] != 0)
            {
                already = TRUE;
                break;
            }
        }
        if (already)
        {
            continue;
        }
        if (g_GlobalLibIndex >= LX_MAX_LIBS)
        {
            Stats->Failed++;
            Stats->LastStatus = 0xC0000023u;
            break;
        }
        {
            ULONG thisIdx = g_GlobalLibIndex;
            g_GlobalLibIndex++;
            LxLoadSharedLibrary(libName, TargetProcess, thisIdx, &Stats->Libs[thisIdx], Stats, Globals);
        }
    }
}

static void LxLoadNeededLibraries(UCHAR *ImageData, ULONG ImageSize, const LX_ELF_LOAD *Load,
                                  const LX_ELF_DYNAMIC_INFO *Info, PEPROCESS TargetProcess,
                                  LX_LIB_STATS *Stats, LX_GLOBAL_TABLE *Globals)
{
    RtlZeroMemory(Stats, sizeof(LX_LIB_STATS));
    g_GlobalLibIndex = 0;
    if (ImageData == NULL || Load == NULL || Info == NULL || TargetProcess == NULL)
    {
        return;
    }
    if (g_SkipNeededLibs != 0)
    {
        return;
    }
    if (g_LdsoSelfBoot != 0)
    {
        CHAR interpPath[260];
        ULONG interpChars = 0;
        if (Info->HasInterp != 0 && Info->InterpOffset != 0 &&
            Info->InterpOffset + Info->InterpSize <= ImageSize)
        {
            ULONG ci;
            for (ci = 0; ci < Info->InterpSize && ci + 1 < RTL_NUMBER_OF(interpPath); ci++)
            {
                interpPath[ci] = (CHAR)ImageData[Info->InterpOffset + ci];
                if (interpPath[ci] == 0)
                {
                    break;
                }
                interpChars = ci + 1;
            }
            interpPath[RTL_NUMBER_OF(interpPath) - 1] = 0;
        }
        else
        {
            interpPath[0] = 0;
        }
        if (interpPath[0] != 0)
        {
            ULONG64 interpBase = LxLoadInterpreterImage(interpPath, TargetProcess);
            if (interpBase != 0)
            {
                Stats->Loaded++;
                Stats->LastStatus = 0;
                g_LdsoBase = interpBase;
            }
            else
            {
                Stats->Failed++;
                Stats->LastStatus = (ULONG)g_InterpLoadStatus;
            }
        }
        else
        {
            Stats->Failed++;
            Stats->LastStatus = 0xC0000034u;
        }
        return;
    }
    LxLoadNeededLibrariesEx(ImageData, ImageSize, Load->MinVaddr, Info, TargetProcess, Stats, Globals);
    {
        ULONG libIdx;
        g_LdsoEntry = 0;
        if (g_LdsoReadProbe == 0)
        {
            for (libIdx = 0; libIdx < LX_MAX_LIBS; libIdx++)
            {
                if (Stats->Libs[libIdx].Used == 0)
                {
                    continue;
                }
                if (Stats->Libs[libIdx].EntryOffset == 0)
                {
                    continue;
                }
                {
                    const char *n = Stats->Libs[libIdx].Name;
                    if (n[0] == 'l' && n[1] == 'd' && n[2] == '-' && n[3] == 'l')
                    {
                        g_LdsoEntry = Stats->Libs[libIdx].BaseAddress + Stats->Libs[libIdx].EntryOffset;
                        g_LdsoBase = Stats->Libs[libIdx].BaseAddress;
                    }
                }
            }
        }
    }
}

static void LxLoadElf(PVOID Buffer, ULONG BufferLength)
{
    LX_ELF_LOAD *load;
    LX_ELF_SEG *segs;
    UCHAR *imageData;
    OBJECT_ATTRIBUTES objectAttributes;
    LARGE_INTEGER maximumSize;
    HANDLE sectionHandle = NULL;
    PVOID processObject = NULL;
    PEPROCESS targetProcess;
    PVOID baseAddress;
    SIZE_T viewSize;
    NTSTATUS status;
    ULONG i;

    g_ElfStatus = 0xFFFFFFFFu;
    g_ElfMapStatus = 0xFFFFFFFFu;
    g_ElfBase = 0;
    g_ElfCopiedTotal = 0;
    g_ElfViewSize = 0;

    for (i = 0; i < LX_ELF_MAX_SEGMENTS; i++)
    {
        g_ElfSegStatus[i] = 0xFFFFFFFFu;
    }

    if (g_LastPicoHandle == 0 || BufferLength < sizeof(LX_ELF_LOAD))
    {
        g_ElfStatus = 0xC0000001u;
        return;
    }

    load = (LX_ELF_LOAD *)Buffer;

    if (load->SegmentCount == 0 || load->SegmentCount > LX_ELF_MAX_SEGMENTS || load->ImageSize == 0)
    {
        g_ElfStatus = 0xC000000Du;
        return;
    }

    segs = (LX_ELF_SEG *)((UCHAR *)Buffer + sizeof(LX_ELF_LOAD));
    imageData = (UCHAR *)Buffer + sizeof(LX_ELF_LOAD) + load->SegmentCount * sizeof(LX_ELF_SEG);

    status = ObReferenceObjectByHandle((HANDLE)g_LastPicoHandle, PROCESS_ALL_ACCESS, *PsProcessType, KernelMode,
                                       &processObject, NULL);
    if (!NT_SUCCESS(status))
    {
        g_ElfStatus = (ULONG)status;
        return;
    }

    targetProcess = (PEPROCESS)processObject;

    if (g_PicoProcessObject != NULL)
    {
        ObDereferenceObject(g_PicoProcessObject);
        g_PicoProcessObject = NULL;
    }

    ObReferenceObject(targetProcess);
    g_PicoProcessObject = targetProcess;

    maximumSize.QuadPart = (LONGLONG)((load->ImageSize + 0xFFF) & ~0xFFFull) + 0x100000ll;
    InitializeObjectAttributes(&objectAttributes, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);

    status = ZwCreateSection(&sectionHandle, SECTION_ALL_ACCESS, &objectAttributes, &maximumSize,
                             PAGE_EXECUTE_READWRITE, SEC_COMMIT, NULL);
    if (!NT_SUCCESS(status))
    {
        g_ElfStatus = (ULONG)status;
        ObDereferenceObject(targetProcess);
        return;
    }

    baseAddress = (PVOID)(ULONG_PTR)load->MinVaddr;
    viewSize = 0;

    status = ZwMapViewOfSection(sectionHandle, (HANDLE)g_LastPicoHandle, &baseAddress, 0, 0, NULL, &viewSize,
                                ViewUnmap, 0, PAGE_EXECUTE_READWRITE);

    g_ElfMapStatus = (ULONG)status;
    g_ElfBase = (ULONG64)(ULONG_PTR)baseAddress;
    g_ElfViewSize = (ULONG64)viewSize;

    if (!NT_SUCCESS(status))
    {
        g_ElfStatus = (ULONG)status;
        ZwClose(sectionHandle);
        ObDereferenceObject(targetProcess);
        return;
    }

    for (i = 0; i < load->SegmentCount; i++)
    {
        SIZE_T copied = 0;

        if (segs[i].FileSize == 0)
        {
            g_ElfSegStatus[i] = 0;
            continue;
        }

        status = MmCopyVirtualMemory(PsGetCurrentProcess(), imageData + segs[i].FileOffset, targetProcess,
                                     (PVOID)(ULONG_PTR)segs[i].Vaddr, (SIZE_T)segs[i].FileSize, KernelMode, &copied);

        g_ElfSegStatus[i] = (ULONG)status;
        g_ElfCopiedTotal += (ULONG64)copied;

        if (!NT_SUCCESS(status))
        {
            g_ElfStatus = (ULONG)status;
            ZwClose(sectionHandle);
            ObDereferenceObject(targetProcess);
            return;
        }
        if (segs[i].MemSize > segs[i].FileSize)
        {
            ULONG64 bssLen = segs[i].MemSize - segs[i].FileSize;
            ULONG64 bssAt = segs[i].Vaddr + segs[i].FileSize;
            NTSTATUS zeroStatus = STATUS_SUCCESS;
            PVOID zeroPool = ExAllocatePoolWithTag(NonPagedPool, 4096, 'zBxL');
            if (zeroPool != NULL)
            {
                ULONG64 remain = bssLen;
                ULONG64 cursor = bssAt;
                RtlZeroMemory(zeroPool, 4096);
                while (remain > 0)
                {
                    SIZE_T chunk = (remain > 4096) ? 4096 : (SIZE_T)remain;
                    SIZE_T zeroed = 0;
                    zeroStatus = MmCopyVirtualMemory(PsGetCurrentProcess(), zeroPool, targetProcess,
                                                     (PVOID)(ULONG_PTR)cursor, chunk, KernelMode, &zeroed);
                    if (!NT_SUCCESS(zeroStatus))
                    {
                        break;
                    }
                    cursor += chunk;
                    remain -= chunk;
                }
                ExFreePoolWithTag(zeroPool, 'zBxL');
            }
            else
            {
                zeroStatus = STATUS_INSUFFICIENT_RESOURCES;
            }
            g_ElfSegStatus[i] = (ULONG)zeroStatus;
    }
        }
    g_ElfEntry = load->EntryPoint;
    RtlCopyMemory(&g_ElfLoad, load, sizeof(LX_ELF_LOAD));

    {
        UCHAR expected[8];
        ULONG64 readBack = 0;
        SIZE_T backSize = 0;
        NTSTATUS backStatus;

        RtlCopyMemory(expected, imageData + segs[0].FileOffset, sizeof(expected));
        g_ElfExpMagic = 0;
        RtlCopyMemory(&g_ElfExpMagic, expected, sizeof(expected));

        backStatus = MmCopyVirtualMemory(targetProcess, (PVOID)(ULONG_PTR)segs[0].Vaddr,
                                         PsGetCurrentProcess(), &readBack, sizeof(readBack), KernelMode, &backSize);
        g_ElfBackStatus = (ULONG)backStatus;
        g_ElfBackSize = (ULONG)backSize;
        g_ElfBackMagic = readBack;
        g_ElfBackVaddr = segs[0].Vaddr;
        {
            ULONG64 ia0 = 0;
            ULONG64 ensec = 0;
            SIZE_T iaSize = 0;
            NTSTATUS iaStatus;
            iaStatus = MmCopyVirtualMemory(targetProcess, (PVOID)(ULONG_PTR)0x4a5f68ull,
                                          PsGetCurrentProcess(), &ia0, sizeof(ia0), KernelMode, &iaSize);
            g_ElfIarrayStatus = (ULONG)iaStatus;
            g_ElfIarrayValue = ia0;
            ensec = 0;
            iaStatus = MmCopyVirtualMemory(targetProcess, (PVOID)(ULONG_PTR)0x4ab0f8ull,
                                          PsGetCurrentProcess(), &ensec, sizeof(ensec), KernelMode, &iaSize);
            g_ElfSecureValue = ensec;
        }
    }

    LxParseElfDynamic(imageData, load->DataSize, load, &g_ElfDynamic);
    LxGlobalTableReset(&g_GlobalSymbols);
    LxLoadNeededLibraries(imageData, load->DataSize, load, &g_ElfDynamic, targetProcess, &g_LibStats,
                          &g_GlobalSymbols);
    if (g_LdsoSelfBoot == 0)
    {
        LxApplyRelocations(imageData, load->DataSize, load, &g_ElfDynamic, targetProcess, &g_RelocStats);
        LxDumpSymbols(imageData, load->DataSize, load, &g_ElfDynamic, &g_SymbolInfo);
        LxBuildStubs(imageData, load->DataSize, load, &g_ElfDynamic, targetProcess, &g_SymbolInfo, &g_StubStats,
                     &g_GlobalSymbols);
    }
    g_TlsCallMark = 0xAAAA0001;
    g_GotArch = LxReadUserU64(targetProcess, 0x401C10ull, &g_GotReadStatus);
    g_StubBytes = LxReadUserU64(targetProcess, 0x500000ull, &g_StubReadStatus);
    g_StubBytes0 = LxReadUserU64(targetProcess, 0x400000ull, NULL);
    g_StubBytes1 = LxReadUserU64(targetProcess, 0x401C08ull, NULL);
    g_StubBytes3 = LxReadUserU64(targetProcess, 0x401C10ull, NULL);
    g_GotDump[1] = g_GotArch;
    g_GotDump[2] = g_StubBytes;
    g_GotDump[7] = g_StubBytes3;
    if (g_LdsoSelfBoot == 0)
    {
    LxSetupTls(targetProcess, g_StubStats.StubAreaBase, &g_LibStats);
    }
    g_GotArchAfterTls = LxReadUserU64(targetProcess, 0x401C10ull, &g_GotReadAfterStatus);
    g_TlsProbe0 = LxReadUserU64(targetProcess, 0x50C000ull, &g_TlsProbe0St);
    g_TlsProbe10 = LxReadUserU64(targetProcess, 0x50C010ull, &g_TlsProbe10St);
    g_TlsProbe28 = LxReadUserU64(targetProcess, 0x50C028ull, NULL);
    g_TlsCallMark = 0xAAAA0002;
    g_TlsEntered = 0xCCCC0002;
    g_TlsInStubBase = 0xCCCC0003;
    {
        ULONG64 dgValue = 0;
        SIZE_T dgRead = 0;
        g_DiagGlobalSinm = LxGlobalTableLookup(&g_GlobalSymbols, "sinm", NULL);
        g_DiagMainGot = 0;
        if (NT_SUCCESS(MmCopyVirtualMemory(targetProcess, (PVOID)(ULONG_PTR)(0x400000ull + 0x1A18ull),
                                           PsGetCurrentProcess(), &dgValue, sizeof(dgValue), KernelMode, &dgRead)))
        {
            g_DiagMainGot = dgValue;
        }
    }

    ZwClose(sectionHandle);
    ObDereferenceObject(targetProcess);
}

static void LxCreatePicoProcess(void)
{
    LX_PICO_ARGS args;
    HANDLE parentHandle = NULL;
    HANDLE picoHandle = NULL;
    PVOID context;
    NTSTATUS status;

    g_LastPicoStatus = 0xFFFFFFFFu;
    g_LastPicoHandle = 0;
    g_ParentHandleStatus = 0xFFFFFFFFu;

    if (g_CreatePicoFn == 0)
    {
        g_LastPicoStatus = 0xC0000001u;
        return;
    }

    context = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x100, 'xtcL');
    if (context == NULL)
    {
        g_LastPicoStatus = 0xC000009Au;
        return;
    }
    RtlZeroMemory(context, 0x100);

    status = ObOpenObjectByPointer(PsGetCurrentProcess(), 0, NULL, 0x80, NULL, KernelMode, &parentHandle);
    g_ParentHandleStatus = (ULONG)status;

    if (!NT_SUCCESS(status))
    {
        g_LastPicoStatus = (ULONG)status;
        ExFreePool(context);
        return;
    }

    args.ParentHandle = (ULONG64)parentHandle;
    args.TokenHandle = 0;
    args.PicoContext = (ULONG64)context;
    args.Flags = 1;

    status = ((NTSTATUS (*)(PVOID, PVOID, PVOID))g_CreatePicoFn)(&args, NULL, &picoHandle);
    g_LastPicoStatus = (ULONG)status;
    g_LastPicoHandle = (ULONG64)picoHandle;

    if (NT_SUCCESS(status))
    {
        g_PicoContext = (ULONG64)context;
    }
    else
    {
        ExFreePool(context);
    }

    ZwClose(parentHandle);
}

static void LxMapPool(void)
{
    PVOID poolBase = NULL;
    SIZE_T poolSize = (SIZE_T)LX_POOL_SIZE;
    NTSTATUS status;
    g_PoolStatus = 0xFFFFFFFFu;
    g_PoolBase = 0;
    if (g_LastPicoHandle == 0 || g_PicoProcessObject == 0)
    {
        return;
    }
    status = ZwAllocateVirtualMemory((HANDLE)g_LastPicoHandle, &poolBase, 0, &poolSize,
                                    MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_PoolStatus = (ULONG)status;
    if (!NT_SUCCESS(status))
    {
        return;
    }
    g_PoolBase = (ULONG64)(ULONG_PTR)poolBase;
    g_PoolSize = (ULONG64)poolSize;
    g_MmapCurrent = g_PoolBase + g_PoolSize / 2;
    if (g_BrkCurrent == 0)
    {
        g_BrkCurrent = g_PoolBase;
    }
    g_MmapDebug[2] = g_PoolBase;
    g_MmapDebug[1] = g_PoolSize;
}

#define LX_PROCESS_VM_ACCESS 0x0028ul

typedef struct _LX_CONTEXT
{
    ULONG64 P1Home;
    ULONG64 P2Home;
    ULONG64 P3Home;
    ULONG64 P4Home;
    ULONG64 P5Home;
    ULONG64 P6Home;
    ULONG ContextFlags;
    ULONG MxCsr;
    USHORT SegCs;
    USHORT SegDs;
    USHORT SegEs;
    USHORT SegFs;
    USHORT SegGs;
    USHORT SegSs;
    ULONG EFlags;
    ULONG64 Dr0;
    ULONG64 Dr1;
    ULONG64 Dr2;
    ULONG64 Dr3;
    ULONG64 Dr6;
    ULONG64 Dr7;
    ULONG64 Rax;
    ULONG64 Rcx;
    ULONG64 Rdx;
    ULONG64 Rbx;
    ULONG64 Rsp;
    ULONG64 Rbp;
    ULONG64 Rsi;
    ULONG64 Rdi;
    ULONG64 R8;
    ULONG64 R9;
    ULONG64 R10;
    ULONG64 R11;
    ULONG64 R12;
    ULONG64 R13;
    ULONG64 R14;
    ULONG64 R15;
    ULONG64 Rip;
} LX_CONTEXT;

static ULONG g_StackSetupStatus = 0xFFFFFFFFu;

static ULONG64 LxSetupStack(ULONG64 StackTop, const LX_ELF_LOAD *Load)
{
    UCHAR buffer[512];
    ULONG64 *slots = (ULONG64 *)buffer;
    ULONG index = 0;
    ULONG64 nameAddress;
    ULONG64 platformAddress;
    ULONG64 randomAddress;
    ULONG64 stackPointer;
    ULONG totalBytes;
    NTSTATUS status;
    PVOID processObject = NULL;
    LX_APC_STATE apcState;
    const char name[] = "busybox";
    const char platform[] = "x86_64";

    g_StackSetupStatus = 0xFFFFFFFFu;

    RtlZeroMemory(buffer, sizeof(buffer));

    nameAddress = StackTop - (ULONG64)sizeof(name);
    platformAddress = nameAddress - (ULONG64)sizeof(platform);
    randomAddress = platformAddress - 16ull;

    slots[index++] = 1;
    slots[index++] = nameAddress;
    slots[index++] = 0;
    slots[index++] = 0;
    slots[index++] = 6;
    slots[index++] = 4096;
    slots[index++] = 3;
    slots[index++] = Load->PhdrAddress;
    slots[index++] = 4;
    slots[index++] = Load->PhdrEntrySize;
    slots[index++] = 5;
    slots[index++] = Load->PhdrCount;
    slots[index++] = 9;
    slots[index++] = Load->EntryPoint;
    if (g_LdsoBase != 0)
    {
        slots[index++] = 7;
        slots[index++] = g_LdsoBase;
    }
    slots[index++] = 11;
    slots[index++] = 0;
    slots[index++] = 12;
    slots[index++] = 0;
    slots[index++] = 13;
    slots[index++] = 0;
    slots[index++] = 14;
    slots[index++] = 0;
    slots[index++] = 23;
    slots[index++] = 0;
    slots[index++] = 25;
    slots[index++] = randomAddress;
    slots[index++] = 15;
    slots[index++] = platformAddress;
    slots[index++] = 16;
    slots[index++] = 0;
    slots[index++] = 17;
    slots[index++] = 100;
    slots[index++] = 31;
    slots[index++] = nameAddress;
    slots[index++] = 0;
    slots[index++] = 0;

    totalBytes = index * sizeof(ULONG64);
    stackPointer = (randomAddress - totalBytes) & ~0xFull;

    status = ObReferenceObjectByHandle((HANDLE)g_LastPicoHandle, LX_PROCESS_VM_ACCESS, *PsProcessType, KernelMode,
                                       &processObject, NULL);
    if (!NT_SUCCESS(status))
    {
        g_StackSetupStatus = (ULONG)status;
        return 0;
    }

    KeStackAttachProcess((PEPROCESS)processObject, (PVOID)&apcState);

    __try
    {
        if (g_ElfBase != 0 && stackPointer > g_ElfBase + 0x100000ull)
        {
            RtlZeroMemory((PVOID)(ULONG_PTR)(stackPointer - 0x100000ull), 0x100000ull);
        }
        {
            ULONG64 tp = stackPointer & ~0xFFFull;
            ULONG64 tend = (StackTop + 0x1000ull) & ~0xFFFull;
            ULONG tpages = 0;
            __try
            {
                while (tp < tend && tpages < 64)
                {
                    *(volatile UCHAR *)(ULONG_PTR)tp = 0;
                    tp += 0x1000ull;
                    tpages++;
                }
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                g_StackTouchFault = tp;
            }
            g_StackTouchPages = tpages;
        }
        RtlCopyMemory((PVOID)(ULONG_PTR)stackPointer, buffer, totalBytes);
        RtlCopyMemory((PVOID)(ULONG_PTR)nameAddress, name, sizeof(name));
        RtlCopyMemory((PVOID)(ULONG_PTR)platformAddress, platform, sizeof(platform));
        {
            UCHAR rnd[16];
            ULONG ri;
            ULONG64 seed = (ULONG64)__rdtsc() ^ ((ULONG64)(ULONG_PTR)StackTop << 16);
            for (ri = 0; ri < 16; ri++)
            {
                seed = seed * 6364136223846793005ull + 1442695040888963407ull;
                rnd[ri] = (UCHAR)(seed >> 33);
            }
            RtlCopyMemory((PVOID)(ULONG_PTR)randomAddress, rnd, 16);
        }
        g_StackSetupStatus = 0;
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        g_StackSetupStatus = 0xE0000003u;
    }

    KeUnstackDetachProcess((PVOID)&apcState);

    ObDereferenceObject(processObject);

    if (g_StackSetupStatus != 0)
    {
        return 0;
    }

    return stackPointer;
}

static void LxCreatePicoThread(void)
{
    ULONG64 threadArgs[0x18];
    HANDLE sectionHandle = NULL;
    OBJECT_ATTRIBUTES objectAttributes;
    LARGE_INTEGER maximumSize;
    PVOID baseAddress;
    SIZE_T viewSize;
    NTSTATUS status;
    HANDLE threadHandle = NULL;
    ULONG64 stackTop;

    g_ThreadStatus = 0xFFFFFFFFu;
    g_StackMapStatus = 0xFFFFFFFFu;
    g_ThreadHandle = 0;

    if (g_LastPicoHandle == 0 || g_CreatePicoThreadFn == 0 || g_ElfEntry == 0 || g_PicoContext == 0)
    {
        g_ThreadStatus = 0xC0000001u;
        return;
    }

    LxMapPool();

    maximumSize.QuadPart = 0x20000;
    InitializeObjectAttributes(&objectAttributes, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);

    status = ZwCreateSection(&sectionHandle, SECTION_ALL_ACCESS, &objectAttributes, &maximumSize,
                             PAGE_READWRITE, SEC_COMMIT, NULL);
    if (!NT_SUCCESS(status))
    {
        g_ThreadStatus = (ULONG)status;
        return;
    }

    baseAddress = (PVOID)0x7FFF00000000ull;
    viewSize = 0;

    status = ZwMapViewOfSection(sectionHandle, (HANDLE)g_LastPicoHandle, &baseAddress, 0, 0, NULL, &viewSize,
                                ViewUnmap, 0, PAGE_READWRITE);
    if (!NT_SUCCESS(status))
    {
        baseAddress = NULL;
        viewSize = 0;
        status = ZwMapViewOfSection(sectionHandle, (HANDLE)g_LastPicoHandle, &baseAddress, 0, 0, NULL, &viewSize,
                                    ViewUnmap, 0, PAGE_READWRITE);
        g_StackMapRetry = 1;
    }
    g_StackMapStatus = (ULONG)status;
    g_StackBase = (ULONG64)(ULONG_PTR)baseAddress;

    if (!NT_SUCCESS(status))
    {
        g_ThreadStatus = (ULONG)status;
        ZwClose(sectionHandle);
        return;
    }

    stackTop = (g_StackBase + 0x20000 - 0x100) & ~0xFull;
    if (g_ElfBase != 0)
    {
        ULONG64 elfStackTop = (g_ElfBase + 0x8000) & ~0xFull;
        if (g_ElfViewSize >= 0x8000)
        {
            elfStackTop = (g_ElfBase + 0x8000) & ~0xFull;
        }
        else
        {
            elfStackTop = (g_ElfBase + g_ElfViewSize - 0x100) & ~0xFull;
        }
        stackTop = elfStackTop;
        g_StackInElf = 1;
    }

    {
        ULONG64 newStackPointer = LxSetupStack(stackTop, &g_ElfLoad);

        if (newStackPointer != 0)
        {
            stackTop = newStackPointer;
        }
    }

    RtlZeroMemory(threadArgs, sizeof(threadArgs));
    threadArgs[0] = g_LastPicoHandle;
    threadArgs[1] = stackTop;
    if (g_LdsoEntry != 0 && g_LdsoExecEnable != 0)
    {
        threadArgs[2] = g_LdsoEntry;
    }
    else
    {
        threadArgs[2] = g_ElfEntry;
    }
    threadArgs[0x17] = g_PicoContext;
    threadArgs[7] = 0x002b0053ull;

    status = ((NTSTATUS (*)(PVOID, PVOID, PVOID))g_CreatePicoThreadFn)(threadArgs, NULL, &threadHandle);

    g_ThreadStatus = (ULONG)status;
    g_ThreadHandle = (ULONG64)threadHandle;

    if (NT_SUCCESS(status) && threadHandle != NULL && g_ResumeThreadFn != 0)
    {
        PVOID threadObject = NULL;
        ULONG previousCount = 0;
        NTSTATUS resumeStatus;

        resumeStatus = ObReferenceObjectByHandle(threadHandle, THREAD_SUSPEND_RESUME, *PsThreadType, KernelMode,
                                                 &threadObject, NULL);

        if (NT_SUCCESS(resumeStatus))
        {
            g_PicoThreadObject = (PETHREAD)threadObject;
            g_ResumeStatus = (ULONG)((NTSTATUS (*)(PVOID, PULONG))g_ResumeThreadFn)(threadObject, &previousCount);
            g_PrevSuspendCount = previousCount;
            ObDereferenceObject(threadObject);
        }
        else
        {
            g_ResumeStatus = (ULONG)resumeStatus;
        }
    }

    ZwClose(sectionHandle);
}

static void LxSelfTestFileAccess(void)
{
    UNICODE_STRING testPath;
    OBJECT_ATTRIBUTES attributes;
    IO_STATUS_BLOCK statusBlock;
    HANDLE handle = NULL;
    NTSTATUS status;

    RtlInitUnicodeString(&testPath, L"\\SystemRoot\\System32\\ntoskrnl.exe");
    InitializeObjectAttributes(&attributes, &testPath, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    status = ZwCreateFile(&handle, GENERIC_READ, &attributes, &statusBlock, NULL, FILE_ATTRIBUTE_NORMAL,
                          FILE_SHARE_READ, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    g_SelfTestSystemRoot = (ULONG)status;
    if (NT_SUCCESS(status))
    {
        ZwClose(handle);
        handle = NULL;
    }

    RtlInitUnicodeString(&testPath, L"\\GLOBAL??\\C:\\hello.x64");
    InitializeObjectAttributes(&attributes, &testPath, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    status = ZwCreateFile(&handle, GENERIC_READ, &attributes, &statusBlock, NULL, FILE_ATTRIBUTE_NORMAL,
                          FILE_SHARE_READ, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    g_SelfTestGlobal = (ULONG)status;
    if (NT_SUCCESS(status))
    {
        ZwClose(handle);
        handle = NULL;
    }

    RtlInitUnicodeString(&testPath, L"\\DosDevices\\C:\\hello.x64");
    InitializeObjectAttributes(&attributes, &testPath, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    status = ZwCreateFile(&handle, GENERIC_READ, &attributes, &statusBlock, NULL, FILE_ATTRIBUTE_NORMAL,
                          FILE_SHARE_READ, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    g_SelfTestDosDevices = (ULONG)status;
    if (NT_SUCCESS(status))
    {
        ZwClose(handle);
    }
}

static NTSTATUS LxrunCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS LxrunDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION stack;
    ULONG code;
    ULONG outLen = 0;
    NTSTATUS status = STATUS_SUCCESS;
    LX_QUERY_RESULT *result;
    ULONG i;

    UNREFERENCED_PARAMETER(DeviceObject);

    stack = IoGetCurrentIrpStackLocation(Irp);
    code = stack->Parameters.DeviceIoControl.IoControlCode;
    result = (LX_QUERY_RESULT *)Irp->AssociatedIrp.SystemBuffer;

    if (code != LX_IOCTL_QUERY && code != LX_IOCTL_REGISTER && code != LX_IOCTL_CREATE_PICO &&
        code != LX_IOCTL_LOAD_ELF && code != LX_IOCTL_CREATE_THREAD)
    {
        status = STATUS_INVALID_DEVICE_REQUEST;
    }
    else if (stack->Parameters.DeviceIoControl.OutputBufferLength < sizeof(LX_QUERY_RESULT))
    {
        status = STATUS_BUFFER_TOO_SMALL;
    }
    else
    {
        if (code == LX_IOCTL_LOAD_ELF)
        {
            ULONG si;

            LxLoadElf(result, stack->Parameters.DeviceIoControl.InputBufferLength);

            RtlZeroMemory(result, sizeof(LX_QUERY_RESULT));
            result->Magic = 0x4C585255;
            result->ElfStatus = g_ElfStatus;
            result->ElfMapStatus = g_ElfMapStatus;
            result->ElfBase = g_ElfBase;
            result->ElfExpMagic = g_ElfExpMagic;
            result->ElfBackMagic = g_ElfBackMagic;
    result->ElfIarrayStatus = g_ElfIarrayStatus;
    result->ElfIarrayValue = g_ElfIarrayValue;
    result->ElfSecureValue = g_ElfSecureValue;
    { ULONG ri; for (ri = 0; ri < 8; ri++) { result->MmapRaw[ri] = g_MmapRaw[ri]; } }
            result->PoolTouchPages = (ULONG64)g_PoolTouchStatus;
    { ULONG bi; for (bi = 0; bi < 8; bi++) { result->BrkProbe[bi] = g_BrkProbe[bi]; } }
    result->BrkRegionBase = g_BrkRegionBase;
    result->BrkRegionSize = g_BrkRegionSize;
    result->BrkRegionStatus = g_BrkRegionStatus;
    result->BrkCommitStatus = g_BrkCommitStatus;
    result->BrkCommitBase = g_BrkCommitBase;
    result->BrkCommitSize = g_BrkCommitSize;
    result->ElfBackVaddr = g_ElfBackVaddr;
            result->ElfBackStatus = g_ElfBackStatus;
            result->ElfBackSize = g_ElfBackSize;
            result->DynInterpVaddr = g_ElfDynamic.InterpVaddr;
            result->DynHasInterp = g_ElfDynamic.HasInterp;
            result->DynHasDynamic = g_ElfDynamic.HasDynamic;
            result->DynDynamicVaddr = g_ElfDynamic.DynamicVaddr;
            result->DynDynamicSize = g_ElfDynamic.DynamicSize;
            result->DynDynamicCount = g_ElfDynamic.DynamicCount;
            result->ParseDbgMinVaddr = g_ParseDbgMinVaddr;
            result->ParseDbgImageSize = g_ParseDbgImageSize;
            result->ParseDbgDynOff = g_ParseDbgDynOff;
    result->ParseDbgStrTab = g_ParseDbgStrTab;
    result->ParseTags2[6] = g_TraceTotal;
    result->ParseTags2[7] = g_WritevFd;
            { ULONG ti; for (ti = 0; ti < 32; ti++) { result->ParseTags[ti] = g_ParseTags[ti]; } for (ti = 0; ti < 8; ti++) { result->ParseTags2[ti] = g_ParseTags2[ti]; } }
            result->DynParseMinVaddr = g_ElfDynamic.StrTabVaddr;
            result->DynStrTabVaddr = g_ElfDynamic.StrTabVaddr;
            result->DynSymTabVaddr = g_ElfDynamic.SymTabVaddr;
            result->DynRelaVaddr = g_ElfDynamic.RelaVaddr;
            result->DynRelaSize = g_ElfDynamic.RelaSize;
            result->DynRelaCount = g_ElfDynamic.RelaCount;
            result->DynJmpRelVaddr = g_ElfDynamic.JmpRelVaddr;
            result->DynJmpRelSize = g_ElfDynamic.JmpRelSize;
            result->DynJmpRelCount = g_ElfDynamic.JmpRelCount;
            result->DynPltGotVaddr = g_ElfDynamic.PltGotVaddr;
            result->DynInitVaddr = g_ElfDynamic.InitVaddr;
            result->DynFiniVaddr = g_ElfDynamic.FiniVaddr;
            result->DynSonameOffset = g_ElfDynamic.SonameOffset;
            result->DynNeededCount = g_ElfDynamic.NeededCount;
            result->RelocRelativeCount = g_RelocStats.RelativeCount;
            result->RelocJumpSlotCount = g_RelocStats.JumpSlotCount;
            result->RelocGlobDatCount = g_RelocStats.GlobDatCount;
            result->RelocUnsupportedCount = g_RelocStats.UnsupportedCount;
            result->RelocWriteFailCount = g_RelocStats.WriteFailCount;
            result->RelocTotalCount = g_RelocStats.TotalCount;
            result->RelocFirstOffset = g_RelocStats.FirstOffset;
            result->RelocFirstAddend = g_RelocStats.FirstAddend;
            result->RelocFirstWritten = g_RelocStats.FirstWritten;
            result->RelocFirstReadBack = g_RelocStats.FirstReadBack;
            result->RelocFirstStatus = (ULONG)g_RelocStats.FirstWriteStatus;
            {
                ULONG gi;
                SIZE_T gr = 0;
                for (gi = 0; gi < 8; gi++)
                {
                    ULONG64 gv = 0;
                    ULONG64 gaddr = 0x401C10ull + (ULONG64)gi * 8ull;
                    if (NT_SUCCESS(MmCopyVirtualMemory(g_PicoProcessObject, (PVOID)(ULONG_PTR)gaddr,
                                                       PsGetCurrentProcess(), &gv, sizeof(gv), KernelMode, &gr)))
                    {
                        result->GotDump[gi] = gv;
                    }
                }
                result->GotArch = result->GotDump[0];
            }
            result->SymTotal = g_SymbolInfo.TotalSyms;
            result->GotArchAfterTls = g_GotArchAfterTls;
            result->GotEnterTls = g_GotEnterTls;
            result->GotPreWrite = g_GotPreWrite;
            result->GotPostWrite = g_GotPostWrite;
            result->StubBytes = g_StubBytes;
            result->StubBytes0 = g_StubBytes0;
            result->StubBytes1 = g_StubBytes1;
            result->StubBytes3 = g_StubBytes3;
            result->GotReadStatus = (ULONG64)g_GotReadStatus;
            result->StubReadStatus = (ULONG64)g_StubReadStatus;
            result->GotReadAfterStatus = (ULONG64)g_GotReadAfterStatus;
            result->TlsEntered = g_TlsEntered;
            result->TlsInTarget = g_TlsInTarget;
            result->TlsInStubBase = g_TlsInStubBase;
            result->TlsInStats = g_TlsInStats;
            result->TlsInLibsUsed = g_TlsInLibsUsed;
            result->TlsInLibsMemsz = g_TlsInLibsMemsz;
            result->TlsInLibsBase = g_TlsInLibsBase;
            result->TlsCallMark = g_TlsCallMark;
            result->TlsBlockBase = g_TlsBlockBase;
            result->TlsBlockSize = g_TlsBlockSize;
            result->TlsSetupDone = g_TlsSetupDone;
            result->TlsHeadAddr = g_TlsHeadAddr;
            result->TlsHeadStatus = g_TlsHeadStatus;
            result->TlsDataStatus = g_TlsDataStatus;
            result->TlsCopyAttempted = g_TlsCopyAttempted;
            result->TlsCopySrc = g_TlsCopySrc;
            result->TlsCopyLen = g_TlsCopyLen;
            result->TlsCopyStatus = g_TlsCopyStatus;
            result->LibTlsOffset[0] = (ULONG)g_LibStats.Libs[0].TlsOffset;
            result->LibTlsOffset[1] = (ULONG)g_LibStats.Libs[1].TlsOffset;
            result->LibTlsOffset[2] = (ULONG)g_LibStats.Libs[2].TlsOffset;
            result->LibTlsOffset[3] = (ULONG)g_LibStats.Libs[3].TlsOffset;
            result->LibTlsMemSize[0] = g_LibStats.Libs[0].TlsMemSize;
            result->LibTlsMemSize[1] = g_LibStats.Libs[1].TlsMemSize;
            result->LibTlsMemSize[2] = g_LibStats.Libs[2].TlsMemSize;
            result->LibTlsMemSize[3] = g_LibStats.Libs[3].TlsMemSize;
            result->LibTlsAllocated[0] = g_LibStats.Libs[0].TlsAllocated;
            result->LibTlsAllocated[1] = g_LibStats.Libs[1].TlsAllocated;
            result->LibTlsAllocated[2] = g_LibStats.Libs[2].TlsAllocated;
            result->LibTlsAllocated[3] = g_LibStats.Libs[3].TlsAllocated;
            result->TpoffCount[0] = g_LibStats.Libs[0].TpoffCount;
            result->TpoffCount[1] = g_LibStats.Libs[1].TpoffCount;
            result->TpoffCount[2] = g_LibStats.Libs[2].TpoffCount;
            result->TpoffCount[3] = g_LibStats.Libs[3].TpoffCount;
            result->TpoffApplied[0] = g_LibStats.Libs[0].TpoffApplied;
            result->TpoffApplied[1] = g_LibStats.Libs[1].TpoffApplied;
            result->TpoffApplied[2] = g_LibStats.Libs[2].TpoffApplied;
            result->TpoffApplied[3] = g_LibStats.Libs[3].TpoffApplied;
            result->SymDumped = g_SymbolInfo.DumpedCount;
            result->SymTruncated = g_SymbolInfo.Truncated;
            result->SymStrTabReadable = g_SymbolInfo.StrTabReadable;
            result->SymStrTabStatus = g_SymbolInfo.StrTabStatus;
            result->SymSymTabVaddr = g_SymbolInfo.SymTabVaddr;
            result->SymStrTabVaddr = g_SymbolInfo.StrTabVaddr;
            result->SymNameFileOffset = g_SymbolInfo.NameFileOffset;
            result->SymNameByte0 = g_SymbolInfo.NameByte0;
            result->SymNameByte1 = g_SymbolInfo.NameByte1;

            result->StubCount = g_StubStats.StubCount;
            result->StubFound = g_StubStats.StubFound;
            result->StubSlotUsed = g_StubStats.StubSlot;
            result->StubUnknown = g_StubStats.StubUnknown;
            result->StubWriteFail = g_StubStats.StubWriteFail;
            result->StubAreaBase = g_StubStats.StubAreaBase;
            result->StubLastAddress = g_StubStats.LastStubAddress;
            result->StubLastSyscall = g_StubStats.LastStubSyscall;
            result->StubLastStatus = (ULONG)g_StubStats.LastStubStatus;
            RtlCopyMemory(result->StubLastName, g_StubStats.LastStubName, 48);
            result->LibAttempted = g_LibStats.Attempted;
            result->LibLoaded = g_LibStats.Loaded;
            result->LibFailed = g_LibStats.Failed;
            result->LibLastStatus = g_LibStats.LastStatus;
            result->DiagGlobalSinm = g_DiagGlobalSinm;
            result->DiagMainGot = g_DiagMainGot;
            result->LibTotalSymbols = g_LibStats.TotalSymbols;
            result->LibTotalRelocs = g_LibStats.TotalRelocs;
            result->LibNameResolveFail = g_LibStats.NameResolveFail;
            result->LibPathResolveFail = g_LibStats.PathResolveFail;

            for (i = 0; i < 4; i++)
            {
                result->LibUsed[i] = g_LibStats.Libs[i].Used;
                result->LibStatus[i] = g_LibStats.Libs[i].LoadStatus;
                result->LibSymCount[i] = g_LibStats.Libs[i].SymCount;
                result->LibFirstSymValue[i] = g_LibStats.Libs[i].FirstSymValue;
                result->LibSymTab[i] = g_LibStats.Libs[i].SymTabVaddr;
                result->LibGot12C0[i] = g_LibStats.Libs[i].GotProbe;
                result->LibRelaCount[i] = g_LibStats.Libs[i].RelaCount;
                result->LibRelaApplied[i] = g_LibStats.Libs[i].RelaApplied;
                result->LibNeededCount[i] = g_LibStats.Libs[i].NeededCount;
                result->LibTlsOffset[i] = (ULONG)g_LibStats.Libs[i].TlsOffset;
            result->LibTlsMemSize[i] = g_LibStats.Libs[i].TlsMemSize;
            result->LibTlsAllocated[i] = g_LibStats.Libs[i].TlsAllocated;
            result->LibRelrCount[i] = g_LibStats.Libs[i].RelrCount;
                result->LibRelrApplied[i] = g_LibStats.Libs[i].RelrApplied;
                result->LibBase[i] = g_LibStats.Libs[i].BaseAddress;
                result->LibImageSize[i] = g_LibStats.Libs[i].ImageSize;
                result->InterpRelaCount = g_InterpRelaCount;
            result->InterpRelaApplied = g_InterpRelaApplied;
            result->InterpRelrCount = g_InterpRelrCount;
            result->InterpRelrApplied = g_InterpRelrApplied;
            result->InterpEntry = g_LdsoEntry;
            result->AtPhdr = g_ElfLoad.PhdrAddress;
            result->AtPhnum = (ULONG64)g_ElfLoad.PhdrCount;
            for (i = 0; i < 4; i++)
            {
                result->FileMmapFail[i] = g_FileMmapFail[i];
            }
            result->InterpLoadStatus = g_InterpLoadStatus;
            result->InterpBase = g_InterpBaseProbe;
            result->LdsoSelfBoot = (ULONG64)g_LdsoSelfBoot;
            result->LdsoEntry = g_LdsoEntry;
                result->LdsoBase = g_LdsoBase;
                RtlCopyMemory(result->LibNames[i], g_LibStats.Libs[i].Name, 48);
            }

            result->GlobalCount = g_GlobalSymbols.Count;
            result->GlobalCapacity = g_GlobalSymbols.Capacity;
            result->GlobalProbeCount = g_GlobalSymbols.ProbeCount;
            result->GlobalProbeHit = g_GlobalSymbols.ProbeHit;
            result->GlobalCrossResolved = g_GlobalSymbols.CrossResolved;
            result->GlobalCrossMiss = g_GlobalSymbols.CrossMiss;
            result->GlobalLastHitAddress = g_GlobalSymbols.LastHitAddress;
            RtlCopyMemory(result->GlobalLastMissName, g_GlobalSymbols.LastMissName, 48);
            RtlCopyMemory(result->GlobalLastHitName, g_GlobalSymbols.LastHitName, 48);

            for (i = 0; i < 8; i++)
            {
                RtlCopyMemory(result->GlobalFirstNames[i], g_GlobalSymbols.Entries[i].Name, 48);
            }

            result->BuiltinWritten = g_BuiltinStats.Written;
            result->BuiltinTotalBytes = g_BuiltinStats.TotalBytes;
            result->BuiltinFailCount = g_BuiltinStats.FailCount;
            result->BuiltinRegistered = g_BuiltinStats.Registered;
            result->BuiltinLastStatus = (ULONG)g_BuiltinStats.LastStatus;
            result->BuiltinAreaBase = g_BuiltinStats.AreaBase;
            result->BuiltinLastAddress = g_BuiltinStats.LastAddress;
            RtlCopyMemory(result->BuiltinLastName, g_BuiltinStats.LastName, 48);
            result->BrkAddress = g_BuiltinStats.BrkAddress;
            result->BrkOkCount = g_BrkOk;
            result->DrvStructSize = (ULONG)sizeof(LX_QUERY_RESULT);
            result->Ent0No = g_EntryDump[0][0];
            result->Ent0P0 = g_EntryDump[0][1];
            result->Ent0P1 = g_EntryDump[0][2];
            result->Ent0P2 = g_EntryDump[0][3];
            result->Ent1No = g_EntryDump[1][0];
            result->Ent1P0 = g_EntryDump[1][1];
            result->Ent1P1 = g_EntryDump[1][2];
            result->Ent1P2 = g_EntryDump[1][3];
            result->EntryCount = g_EntryCount;
            result->BrkDbg0 = g_BrkDebug[0];
            result->BrkDbg1 = g_BrkDebug[1];
            result->BrkDbg2 = g_BrkDebug[2];
            result->BrkDbg3 = g_BrkDebug[3];
            result->BrkDbg4 = g_BrkDebug[4];
            result->BrkDbg5 = g_BrkDebug[5];
            result->BrkDumpCount = g_BrkDumpCount;
            result->BrkRejectCount = g_BrkReject;
            result->BrkLastBad = g_BrkLastBad;
            result->BrkInitStatus = g_BuiltinStats.BrkInitStatus;

            for (i = 0; i < LX_MAX_SYMBOLS; i++)
            {
                result->SymNameOffsets[i] = g_SymbolInfo.Entries[i].NameOffset;
                result->SymRelocOffsets[i] = g_SymbolInfo.Entries[i].RelocOffset;
                RtlCopyMemory(result->SymNames[i], g_SymbolInfo.Entries[i].Name, 32);
            }

            for (i = 0; i < 8; i++)
            {
                result->DynNeededOffsets[i] = g_ElfDynamic.NeededOffsets[i];
            }
            result->ElfCopied = g_ElfCopiedTotal;
            result->ElfViewSize = g_ElfViewSize;

            for (si = 0; si < LX_ELF_MAX_SEGMENTS; si++)
            {
                result->ElfSegStatus[si] = g_ElfSegStatus[si];
            }

            for (i = 0; i < 16; i++)
            {
                result->MmapDebug[i] = g_OverlayDiag[i];
            }
            outLen = sizeof(LX_QUERY_RESULT);
            status = STATUS_SUCCESS;
        }
        else
        {
            RtlZeroMemory(result, sizeof(LX_QUERY_RESULT));

            result->Magic = 0x4C585255;
        result->DeviceOk = 1;
        result->HasExport = (g_PsRegisterPicoProvider != NULL) ? 1 : 0;
        result->ExportAddr = (ULONG64)g_PsRegisterPicoProvider;

        if (g_PsRegisterPicoProvider != NULL)
        {
            ULONG i;

            __try
            {
                for (i = 0; i < 16; i++)
                {
                    result->ThunkBytes[i] = *(UCHAR *)((UCHAR *)g_PsRegisterPicoProvider + i);
                }
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                result->ThunkBytes[0] = 0xDE;
            }

            __try
            {
                const UCHAR *createAddr = (const UCHAR *)g_PsRegisterPicoProvider + 0x120;

                for (i = 0; i < 64; i++)
                {
                    result->CreateBytes[i] = createAddr[i];
                }
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                result->CreateBytes[0] = 0xDE;
            }

            __try
            {
                const UCHAR *full = (const UCHAR *)g_PsRegisterPicoProvider;

                for (i = 0; i < 256; i++)
                {
                    result->FullBytes[i] = full[i];
                }
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                result->FullBytes[0] = 0xDE;
            }
        }
        result->NtosBase = g_NtosBase;
        result->FoundNameLen = g_NtosFoundNameLen;
        RtlCopyMemory(result->FoundName, g_NtosFoundName, sizeof(result->FoundName));
        RtlCopyMemory(result->EntryRaw, g_NtosEntryRaw, sizeof(result->EntryRaw));

        if (g_NtosBase != 0)
        {
            ULONG i;

            __try
            {
                result->AltFlag4 = *(ULONG *)((UCHAR *)g_NtosBase + 0xCEDD20u);
                for (i = 0; i < 8; i++)
                {
                    result->AltFlagNear[i] = *(UCHAR *)((UCHAR *)g_NtosBase + 0xCEDD20u - 4 + i);
                }
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                result->AltFlag4 = 0xDEAD0003u;
            }
        }

        if (g_NtosBase != 0)
        {
            __try
            {
                result->SizeOfImage = *(ULONG *)((UCHAR *)g_NtosBase + 0x50);
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                result->SizeOfImage = 0xDEAD0001u;
            }
        }

        if (code == LX_IOCTL_REGISTER)
        {
            UCHAR info[LX_PICO_INFO_SIZE];
            UCHAR routines[LX_PICO_ROUTINES_SIZE];
            NTSTATUS (*registerProvider)(PVOID, PVOID);
            ULONG64 ntBase;
            volatile UCHAR *flag;

            result->RegisterStatus = 0x5E5E5E01u;
            g_RegExportAtRegister = (ULONG64)g_PsRegisterPicoProvider;
            g_RegNtosAtRegister = g_NtosBase;

            RtlZeroMemory(info, sizeof(info));
            RtlZeroMemory(routines, sizeof(routines));

            {
                ULONG64 infoSize = LX_PICO_INFO_SIZE;
                ULONG64 routinesSize = LX_PICO_ROUTINES_SIZE;
                ULONG64 sysDispatchHandler = (ULONG64)&LxSysDispatch;
                ULONG64 handlers[6];

                handlers[0] = (ULONG64)&LxThreadExit;
                handlers[1] = (ULONG64)&LxProcessExit;
                handlers[2] = (ULONG64)&LxDispatchException;
                handlers[3] = (ULONG64)&LxProcessTerminate;
                handlers[4] = (ULONG64)&LxWalkUserStack;
                handlers[5] = (ULONG64)&LxProtectedRanges;

                RtlCopyMemory(&info[0], &infoSize, sizeof(infoSize));
                RtlCopyMemory(&routines[0], &routinesSize, sizeof(routinesSize));
                RtlCopyMemory(&info[8], &sysDispatchHandler, sizeof(sysDispatchHandler));
                RtlCopyMemory(&info[0x10], handlers, sizeof(handlers));

                g_SyscallHandlerAddr = sysDispatchHandler;
            }

            /*
             * 内核版本无关的 PsRegisterPicoProvider 内部定位：
             * 扫描函数体，找到两条 RIP 相对位移相同的 cmp/mov 指令，
             * 它们都指向 PspPicoRegistrationDisabled 与 _PspPicoProviderRoutines。
             * 旧实现用硬编码偏移 0x29E5C0 / 0x29E5D1，内核版本一变就失效。
             */
            if (g_PsRegisterPicoProvider != NULL)
            {
                PUCHAR fnBase = (PUCHAR)g_PsRegisterPicoProvider;
                ULONG scan;
                LONG posFlag;
                LONG posRoutines;

                g_ScanTried = 1;
                posFlag = -1;
                posRoutines = -1;
                for (scan = 0; scan < (ULONG)(PICO_SCAN_BYTES - 8); scan++)
                {
                    PUCHAR p = fnBase + scan;
                    if (*(p) == 0x38 && *(p + 1) == 0x05)
                    {
                        if (posFlag < 0)
                        {
                            posFlag = (LONG)scan;
                        }
                    }
                    if (posFlag >= 0)
                    {
                        break;
                    }
                }
                g_ScanReached = 1;
                g_ScanFlagDisp = (posFlag >= 0) ? (ULONG64)posFlag : 0;
                g_ScanRoutinesDisp = (posRoutines >= 0) ? (ULONG64)posRoutines : 0;

                if (posFlag >= 0)
                {
                    LONG delta = *(LONG *)(fnBase + posFlag + 2);
                    g_FlgAddrFromScan = (ULONG64)(fnBase + posFlag + 6 + delta);
                    g_FlagRipDisp = delta;
                }
                if (posRoutines >= 0)
                {
                    LONG delta = *(LONG *)(fnBase + posRoutines + 3);
                    g_RtnAddrFromScan = (ULONG64)(fnBase + posRoutines + 7 + delta);
                }
                if (posFlag >= 0 || posRoutines >= 0)
                {
                    g_ScanFound = 1;
                }
            }
            g_RegExportAtRegister = (ULONG64)g_PsRegisterPicoProvider;
            g_RegNtosAtRegister = g_NtosBase;
            {
                ULONG raw;
                for (raw = 0; raw < 64; raw++)
                {
                    result->RegRawBytes[raw] = *((PUCHAR)g_PsRegisterPicoProvider + raw);
                }
            }
            result->ScanTried = g_ScanTried;
            result->ScanReached = g_ScanReached;
            result->ScanFault = g_ScanFault;
            result->ScanFound = g_ScanFound;
            result->ScanFlagDisp = g_ScanFlagDisp;
            result->ScanRoutinesDisp = g_ScanRoutinesDisp;
            result->FlgAddrFromScan = g_FlgAddrFromScan;
            result->RtnAddrFromScan = g_RtnAddrFromScan;
            registerProvider = (NTSTATUS (*)(PVOID, PVOID))g_PsRegisterPicoProvider;

            result->LockedBytes[6] = routines[0];
            result->OldFlag = 0xBB;
            result->RegFnAddr = (ULONG64)registerProvider;
            result->RegPtrAddr = (ULONG64)(ULONG_PTR)&g_PsRegisterPicoProvider;
            result->RegAtExport = (ULONG64)g_PsRegisterPicoProvider;
            result->RegAtNtos = g_NtosBase;
            result->RegAtRegisterEntry = 0x7E7E7E7Eull;
            result->RegisterStatus = (ULONG)registerProvider(info, routines);
            result->LockedBytes[7] = routines[0];

            ntBase = g_NtosBase;
            if (ntBase != 0)
            {
 flag = (volatile UCHAR *)(ULONG_PTR)((g_FlgAddrFromScan != 0)
                     ? g_FlgAddrFromScan
                     : (g_NtosBase + LX_RVA_PSP_PICO_REG_DISABLED));
                g_FlagFromScanUsed = (g_FlgAddrFromScan != 0) ? 1 : 0;
                g_FlagAddrUsed = (ULONG64)flag;
                g_FlagFromBase = 1;
                result->FlagAddr = (ULONG64)flag;
                result->NtosBase = ntBase;
                result->LockFnAddr = 0;
                result->UnlockFnAddr = 0;

                result->OldFlag = 0xCC;
                result->LockedBytes[0] = 0xCC;
                result->LockedBytes[1] = 0xCC;
                result->LockedBytes[2] = 0xCC;

                __try
                {
                    const UCHAR *routinesGlobal = (const UCHAR *)g_PsRegisterPicoProvider + LX_ROUTINES_RIP_DISP;
                    ULONG k;

                    result->RoutinesAddr = (ULONG64)routinesGlobal;
                    for (k = 0; k < 16; k++)
                    {
                        result->RoutinesBytes[k] = routinesGlobal[k];
                    }

                    result->OldFlag = (ULONG)(*flag);
                    *flag = 0;
                    result->LockedBytes[0] = *flag;
                    result->LockedBytes[2] = (UCHAR)(*(PULONG64)&info[0]);
                    result->LockedBytes[3] = (UCHAR)(*(PULONG64)&routines[0]);
                    result->RegisterStatus2 = (ULONG)registerProvider(info, routines);
                    result->LockedBytes[1] = *flag;
                    result->LockedBytes[4] = (UCHAR)(*(PULONG64)&info[0]);
                    result->LockedBytes[5] = (UCHAR)(*(PULONG64)&routines[0]);

                    if (result->RegisterStatus2 == 0)
                    {
                        ULONG64 createFn = *(ULONG64 *)&routines[8];
                        ULONG m;

                        for (m = 0; m < 96; m++)
                        {
                            result->RoutinesBytes[m] = routines[m];
                        }

                        result->CreateFnAddr = createFn;
                        g_CreatePicoFn = createFn;
                        g_CreatePicoThreadFn = *(ULONG64 *)&routines[0x10];
                        g_ResumeThreadFn = *(ULONG64 *)&routines[0x40];
                        g_SuspendThreadFn = *(ULONG64 *)&routines[0x50];
                        g_TerminateThreadFn = *(ULONG64 *)&routines[0x38];
                        g_SetDescriptorBaseFn = *(ULONG64 *)&routines[0x48];
                        g_GetContextFn = *(ULONG64 *)&routines[0x28];
                        if (createFn != 0)
                        {
                            __try
                            {
                                for (m = 0; m < 32; m++)
                                {
                                    result->CreateFnBytes[m] = ((const UCHAR *)createFn)[m];
                                }
                            }
                            __except (EXCEPTION_EXECUTE_HANDLER)
                            {
                                result->CreateFnBytes[0] = 0xDE;
                            }
                        }
                    }
                }
                __except (EXCEPTION_EXECUTE_HANDLER)
                {
                    result->RegisterStatus2 = 0xE0000001u;
                }
            }

            g_RegisterStatus = result->RegisterStatus;
            g_RegisterStatus2 = result->RegisterStatus2;
            g_OldFlag = result->OldFlag;
            g_FlagAddr = result->FlagAddr;

            status = STATUS_SUCCESS;
        }
        else if (code == LX_IOCTL_CREATE_PICO)
        {
            LxCreatePicoProcess();
            result->PicoHandle = g_LastPicoHandle;
            result->PicoStatus = g_LastPicoStatus;
            result->ParentStatus = g_ParentHandleStatus;
        }
        else if (code == LX_IOCTL_CREATE_THREAD)
        {
            LxCreatePicoThread();
            result->ThreadStatus = g_ThreadStatus;
            result->StackMapStatus = g_StackMapStatus;
            result->StatDebug[11] = (ULONG64)g_StackMapRetry;
            result->StackBase = g_StackBase;
            result->ThreadHandle = g_ThreadHandle;
            result->SyscallCount = g_SyscallCount;
            result->LastSyscallNo = g_LastSyscallNo;
            result->SyscallHandler = g_SyscallHandlerAddr;
            result->ResumeStatus = g_ResumeStatus;
            result->PrevSuspendCount = g_PrevSuspendCount;
        }
        else
        {
            result->RegisterStatus = g_RegisterStatus;
            result->RegisterStatus2 = g_RegisterStatus2;
            result->OldFlag = g_OldFlag;
            result->FlagAddr = g_FlagAddr;

            result->ThreadStatus = g_ThreadStatus;
            result->StackBase = g_StackBase;
            result->ThreadHandle = g_ThreadHandle;
            result->SyscallCount = g_SyscallCount;
            result->LastSyscallNo = g_LastSyscallNo;
            result->SyscallHandler = g_SyscallHandlerAddr;
            result->PicoHandle = g_LastPicoHandle;
            result->PicoStatus = g_LastPicoStatus;
            result->ElfStatus = g_ElfStatus;
            result->ElfBase = g_ElfBase;
            result->ElfCopied = g_ElfCopiedTotal;
            result->ThreadExitCount = g_ThreadExitCount;
            result->ProcessExitCount = g_ProcessExitCount;
            result->ExceptionCount = g_ExceptionCount;
            result->ProcessTerminateCount = g_ProcessTerminateCount;

            for (i = 0; i < 64; i++)
            {
                result->ContextDump[i] = g_ContextDump[i];
            }

            for (i = 0; i < 8; i++)
            {
                result->ArgsDump[i] = g_ArgsDump[i];
            }

            for (i = 0; i < 64; i++)
            {
                result->SyscallHistory[i] = g_SyscallHistory[i];
            }

            result->SyscallHistoryCount = g_SyscallHistoryCount;
            result->PoolStatus = g_PoolStatus;
            result->PoolBase = g_PoolBase;
            result->BrkCurrent = g_BrkCurrent;
            result->MmapCurrent = g_MmapCurrent;
            result->WriteLength = g_WriteLength;
            result->WriteCount = g_WriteCount;
            result->ExitCalled = g_ExitCalled;
            result->TlsBlockBase = g_TlsBlockBase;
            result->TlsBlockSize = g_TlsBlockSize;
            result->TlsSetupDone = g_TlsSetupDone;
            result->TlsHeadStatus = g_TlsHeadStatus;
            result->TlsDataStatus = g_TlsDataStatus;
            result->TlsHeadAddr = g_TlsHeadAddr;
            result->TlsCopyAttempted = g_TlsCopyAttempted;
            result->TlsCopySrc = g_TlsCopySrc;
            result->TlsCopyLen = g_TlsCopyLen;
            result->TlsCopyStatus = g_TlsCopyStatus;
            result->TlsEntered = g_TlsEntered;
            result->TlsInStubBase = g_TlsInStubBase;
            result->TlsInStats = g_TlsInStats;
            result->TlsInLibsUsed = g_TlsInLibsUsed;
            result->TlsInLibsMemsz = g_TlsInLibsMemsz;
            result->TlsInLibsBase = g_TlsInLibsBase;
            result->TlsCallMark = g_TlsCallMark;
            result->TlsInTarget = g_TlsInTarget;
            result->FlagAddrUsed = g_FlagAddrUsed;
            result->FlagFromBase = g_FlagFromBase;
            result->FsBaseAfterSet = g_FsBaseAfterSet;
            result->FsPatchedThread = g_FsPatchedThread;
            result->FsPatchedValue = g_FsPatchedValue;
            result->FsPatchFault = g_FsPatchFault;
            result->StubBytes0 = g_StubBytes0;
            result->StubBytes1 = g_StubBytes1;
            result->StubBytes3 = g_StubBytes3;
            result->GotEnterTls = g_GotEnterTls;
            result->GotPreWrite = g_GotPreWrite;
            result->GotPostWrite = g_GotPostWrite;
            result->GotArchAfterTls = g_GotArchAfterTls;
            result->StubBytes = g_StubBytes;
            result->GotArch = g_GotArch;
            result->GotDump[0] = g_GotDump[0];
            result->GotDump[1] = g_GotDump[1];
            result->GotDump[2] = g_GotDump[2];
            result->GotDump[7] = g_GotDump[7];
            result->GotReadStatus = (ULONG64)g_GotReadStatus;
            result->StubReadStatus = (ULONG64)g_StubReadStatus;
            result->GotReadAfterStatus = (ULONG64)g_GotReadAfterStatus;
            result->ElfExpMagic = g_ElfExpMagic;
            result->ElfBackMagic = g_ElfBackMagic;
            result->ElfBackVaddr = g_ElfBackVaddr;
            result->ElfBackStatus = g_ElfBackStatus;
            result->ElfBackSize = g_ElfBackSize;
            result->ArchArg0 = g_ArchArg0;
            result->ArchArg1 = g_ArchArg1;
            result->ArchArg2 = g_ArchArg2;
            result->ArchArg3 = g_ArchArg3;
            result->ArchArg4 = g_ArchArg4;
            result->ArchArg5 = g_ArchArg5;
            result->FsSetOk = g_FsSetOk;
            result->FsSetAttempt = g_FsSetAttempt;
            result->FsSetAddr = g_FsSetAddr;
            result->FsSetCalled = g_FsSetCalled;
            result->ArchCurThread = g_ArchCurThread;
            result->ArchPicoThread = g_ArchPicoThread;
            result->ArchThreadSame = g_ArchThreadSame;
            result->ArchCurProcess = g_ArchCurProcess;
            result->StubViewSize = g_StubStats.StubViewSize;
            result->TlsProbe0 = g_TlsProbe0;
            result->TlsProbe10 = g_TlsProbe10;
            result->TlsProbe28 = g_TlsProbe28;
            result->TlsProbe0St = (ULONG64)g_TlsProbe0St;
            result->TlsProbe10St = (ULONG64)g_TlsProbe10St;
            result->Kthread678 = g_Kthread678;
            result->Kthread680 = g_Kthread680;
            result->Kthread678After = g_Kthread678After;
            result->Kthread678Patched = g_Kthread678Patched;
            result->ExitMsr = g_ExitMsr;
            result->ExitKthread678 = g_ExitKthread678;
            result->ExitKthread74 = g_ExitKthread74;
            result->ExitThreadPtr = g_ExitThreadPtr;
            result->ExitTlsLive = g_ExitTlsLive;
            result->PreResumeFs = g_PreResumeFs;
            result->FsRestoreCount = g_FsRestoreCount;
            result->FsRestoreFault = g_FsRestoreFault;
            result->ExcCode = g_ExcCode;
            result->ExcAddress = g_ExcAddress;
            result->ExcMsr = g_ExcMsr;
            result->ExcArg0 = g_ExcArg0;
            result->ExcArg1 = g_ExcArg1;
            result->ExcArg2 = g_ExcArg2;
            result->ExcAddrSeq[0] = g_ExcAddrSeq[0];
            result->ExcAddrSeq[1] = g_ExcAddrSeq[1];
            result->ExcAddrSeq[2] = g_ExcAddrSeq[2];
            result->ExcAddrSeq[3] = g_ExcAddrSeq[3];
            result->ExitTermStatus = (ULONG64)g_ExitTermStatus;
            result->FsUserValue = g_FsUserValue;
            result->FsUserMarker = g_FsUserMarker;
            result->ExcContextStatus = (ULONG64)g_ExcContextStatus;
            result->ExcCtxRip = g_ExcCtxRip;
            result->ExcCtxRsp = g_ExcCtxRsp;
            result->ExcCtxRax = g_ExcCtxRax;
            result->ExcCtxRdi = g_ExcCtxRdi;
            result->ExcTrapFrame = g_ExcTrapFrame;
            result->FsSetTlsLive = g_FsSetTlsLive;
            result->UserFsBefore = g_UserFsBefore;
            result->UserFsAfter = g_UserFsAfter;
            result->FsAddrRedirected = (ULONG64)g_FsAddrRedirected;
            result->TlsPoolBase = g_TlsPoolBase;
            result->TlsSectionStatus = (ULONG64)g_TlsSectionStatus;
            result->TlsViewStatus = (ULONG64)g_TlsViewStatus;
            result->TlsInElfBss = (ULONG64)g_TlsInElfBss;
            result->FsAutoSetDone = (ULONG64)g_FsAutoSetDone;
            result->FsBaseAutoSet = g_FsBaseAutoSet;
            result->FsSelfImplemented = (ULONG64)g_FsSelfImplemented;
            result->FsSyscallRefreshes = g_FsSyscallRefreshes;
            result->FsSyscallRefreshFault = (ULONG64)g_FsSyscallRefreshFault;
            result->DispatchStackFirst = g_DispatchStackFirst;
            result->DispatchStack5 = g_DispatchStack5;
            result->MsrLstarFirst = g_MsrLstarFirst;
            result->MsrSfmaskFirst = g_MsrSfmaskFirst;
            result->MsrEferFirst = g_MsrEferFirst;
            result->MsrLstar5 = g_MsrLstar5;
            result->MsrSfmask5 = g_MsrSfmask5;
            result->MsrEfer5 = g_MsrEfer5;
            result->StackInElf = (ULONG64)g_StackInElf;
            result->Irql1 = g_Irql1;
            result->Irql3 = g_Irql3;
            result->Irql5 = g_Irql5;
            result->K24a1 = g_K24a1;
            result->K24a5 = g_K24a5;
            result->K1e4_1 = g_K1e4_1;
            result->K1e4_5 = g_K1e4_5;
            result->TrapGdtWrites = g_TrapGdtWrites;
            result->TrapGdtFault = (ULONG64)g_TrapGdtFault;
            result->ExcPteVa = g_ExcPteVa;
            result->ExcPteValue = g_ExcPteValue;
            result->ExcCodeBytes = g_ExcCodeBytes;
            result->ExcTailWords[0] = g_ExcTailWords[0];
            result->ExcTailWords[1] = g_ExcTailWords[1];
            result->ExcTailWords[2] = g_ExcTailWords[2];
            result->ExcTailWords[3] = g_ExcTailWords[3];
            result->ExcTailWords[4] = g_ExcTailWords[4];
            result->ExcTailWords[5] = g_ExcTailWords[5];
            result->ExcTailWords[6] = g_ExcTailWords[6];
            result->ExcTailWords[7] = g_ExcTailWords[7];
            result->ExcFrameWords[0] = g_ExcFrameWords[0];
            result->ExcFrameWords[1] = g_ExcFrameWords[1];
            result->ExcFrameWords[2] = g_ExcFrameWords[2];
            result->ExcFrameWords[3] = g_ExcFrameWords[3];
            result->ExcFrameWords[4] = g_ExcFrameWords[4];
            result->ExcFrameWords[5] = g_ExcFrameWords[5];
            result->ExcFrameWords[6] = g_ExcFrameWords[6];
            result->ExcFrameWords[7] = g_ExcFrameWords[7];
            result->ExcFrameWords[8] = g_ExcFrameWords[8];
            result->ExcFrameWords[9] = g_ExcFrameWords[9];
            result->StubAreaBase = g_StubStats.StubAreaBase;
            result->FsSetFault = g_FsSetFault;
            result->FlagFromScanUsed = g_FlagFromScanUsed;
            result->ScanFound = g_ScanFound;
            result->ScanFlagDisp = g_ScanFlagDisp;
            result->ScanRoutinesDisp = g_ScanRoutinesDisp;
            result->ScanReached = g_ScanReached;
            result->ScanTried = g_ScanTried;
            result->RegFnAddr = g_RegFnAddr;
            result->RegPtrAddr = g_RegPtrAddr;
            result->RegExportAtRegister = g_RegExportAtRegister;
            result->RegNtosAtRegister = g_RegNtosAtRegister;
            result->ScanFault = g_ScanFault;
            result->FlgAddrFromScan = g_FlgAddrFromScan;
            result->RtnAddrFromScan = g_RtnAddrFromScan;
            result->ExitCode = g_ExitCode;
            result->LastSyscallResult = g_LastSyscallResult;
            result->StackSetupStatus = g_StackSetupStatus;

            for (i = 0; i < 8; i++)
            {
                result->ExceptionDump[i] = g_ExceptionDump[i];
            }

            result->FsBaseAfter = g_FsBaseAfter;
            result->ArchPrctlCalls = g_ArchPrctlCalls;
            result->WriteStatus = g_WriteStatus;
            result->WriteFd = g_WriteFd;
            result->ContextRdx = g_ContextRdx;
            result->GetContextStatus = g_GetContextStatus;
            result->OpenCount = g_OpenCount;
            result->LastOpenFd = g_LastOpenFd;
            result->LastOpenStatus = g_LastOpenStatus;
            result->ReadCount = g_ReadCount;
            result->LastReadStatus = g_LastReadStatus;
            RtlCopyMemory(result->LastOpenPath, g_LastOpenPath, sizeof(result->LastOpenPath));
            RtlCopyMemory(result->LastNtPath, g_LastNtPath, sizeof(result->LastNtPath));
            result->SelfTestSystemRoot = g_SelfTestSystemRoot;
            result->SelfTestGlobal = g_SelfTestGlobal;
            result->SelfTestDosDevices = g_SelfTestDosDevices;
            result->PicoProcessObjectSet = (g_PicoProcessObject != NULL) ? 1 : 0;
            result->ProbeMagicWritten = g_ProbeMagicWritten;
            result->ProbeMagicReadback = g_ProbeMagicReadback;
            result->ProbeMagicOk = g_ProbeMagicOk;
            result->MmapCount = g_MmapCount;
            result->LastMmapAddress = g_LastMmapAddress;
            result->LastMmapStatus = g_LastMmapStatus;

            RtlZeroMemory(result->MmapContext, sizeof(result->MmapContext));
            for (i = 0; i < 24; i++)
            {
                result->MmapContext[i] = g_ExcDynTags[i];
            }
            for (i = 0; i < 8; i++)
            {
                result->MmapContext[24 + i] = g_ExcLInfo[i];
            }
            for (i = 0; i < 4; i++)
            {
                result->MmapContext[32 + i] = g_ExcDynTail[i];
            }
            result->MmapContext[35] = g_ExcEscapePage;
            result->MmapContext[36] = g_ExcEscapeCount;
            result->MmapContext[37] = g_ExcRepeatRip;
            result->MmapContext[38] = (ULONG64)g_ExcRepeatCount;
            result->MmapContext[39] = (ULONG64)g_ExcEscapeStatus;
            result->MmapContext[34] = g_ExcEscapeBase;
            for (i = 0; i < 28; i++)
            {
                result->FileMapTrace[i] = g_FileMapTrace[i];
            }
            for (i = 0; i < 8; i++)
            {
                result->MmapRaw[i] = g_FileMmapSeq[i];
            }
            result->FileMapTraceCount = g_FileMapTraceCount;
            result->SeekCount = g_SeekCount;
            result->LastSeekResult = g_LastSeekResult;
            for (i = 0; i < 16; i++)
            {
                result->MmapDebug[i] = g_MmapDebug[i];
            }


            for (i = 0; i < 12; i++)
            {
                result->ReadDebug[i] = g_ReadDebug[i];
            }
            for (i = 0; i < 8; i++)
            {
                RtlCopyMemory(result->SlotText[i], g_SlotText[i], 48);
            }
            for (i = 0; i < 12; i++)
            {
                result->StatDebug[i] = g_StatDebug[i];
            }
            result->StatDebug[0] = g_NfaCount;
            result->StatDebug[1] = g_NfaDirFd;
            result->StatDebug[2] = g_NfaPath;
            result->StatDebug[3] = g_NfaStat;
            result->StatDebug[4] = g_NfaFlags;
            result->StatDebug[5] = g_NfaMvStatus;
            result->StatDebug[6] = g_NfaCopyW0;
            result->StatDebug[7] = g_NfaCopyStr;
            result->StatDebug[8] = g_WritevStatus;
            result->StatDebug[9] = g_WritevCnt;
            result->StatDebug[10] = g_WritevBase;
            result->StatDebug[11] = g_WritevIovBase;
            result->ReadDebug[0] = g_ExcRecNParam;
            result->ReadDebug[1] = g_ExcRecInfo0;
            result->StatDebug[0] = g_WritevParams2;
            result->StatDebug[1] = g_WritevParams3;
            result->StatDebug[2] = g_WritevParams4;
            result->StatDebug[3] = g_WritevParams5;
            result->StatDebug[4] = g_WritevParams6;
            result->StatDebug[5] = g_WritevParams7;
            result->StatDebug[6] = g_WritevParams0;
            result->StatDebug[7] = g_WritevParams1;
            result->ReadDebug[0] = g_ExcRecNParam;
            result->ReadDebug[1] = g_ExcRecInfo0;
            result->ReadDebug[2] = g_ExcRecCode;
            result->ReadDebug[3] = g_ExcRecAddr;
            result->ReadDebug[4] = g_ExcRecInfo1;
            result->ReadDebug[5] = g_ExcCr2;
            result->ReadDebug[6] = (ULONG64)g_ExcFuseTripped;
            result->ReadDebug[7] = g_ExitCalled;

            result->GetDentsCount = g_GetDentsCount;
            result->GetDentsStatus = g_GetDentsStatus;
            result->GetDentsBytes = g_GetDentsBytes;
            result->StatCount = g_StatCount;
            result->LastStatStatus = g_LastStatStatus;
            result->LastStatSize = g_LastStatSize;
            result->LastStatMode = g_LastStatMode;
            RtlCopyMemory(result->LastDirectoryPath, g_LastDirectoryPath, sizeof(result->LastDirectoryPath));
            RtlCopyMemory(result->LastStatPath, g_LastStatPath, sizeof(result->LastStatPath));

            for (i = 0; i < 8; i++)
            {
                result->WriteDebug[i] = g_WriteDebug[i];
            }

            for (i = 0; i < 64; i++)
            {
                result->WriteContext[i] = g_WriteContext[i];
            }

            RtlCopyMemory(result->WriteBuffer, g_WriteBuffer, sizeof(result->WriteBuffer));
        }

        for (i = 0; i < 16; i++)
        {
            result->MmapDebug[i] = g_MmapDebug[i];
        }
        for (i = 0; i < 24; i++)
        {
            result->MmapContext[i] = g_ExcDynTags[i];
        }
        for (i = 0; i < 8; i++)
        {
            result->MmapContext[24 + i] = g_ExcLInfo[i];
        }
        for (i = 0; i < 4; i++)
        {
            result->MmapContext[32 + i] = g_ExcDynTail[i];
        }
        result->MmapContext[35] = g_ExcEscapePage;
        result->MmapContext[36] = g_ExcEscapeCount;
        result->MmapContext[37] = g_ExcRepeatRip;
        result->MmapContext[38] = (ULONG64)g_ExcRepeatCount;
        result->MmapContext[39] = (ULONG64)g_ExcEscapeStatus;
        result->MmapContext[34] = g_ExcEscapeBase;
        for (i = 0; i < 16; i++)
        {
            result->MmapDebug[i] = g_OverlayDiag[i];
        }
        outLen = sizeof(LX_QUERY_RESULT);
        }
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = outLen;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

VOID LxrunUnload(PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING symLink;

    UNREFERENCED_PARAMETER(DriverObject);

    RtlInitUnicodeString(&symLink, LX_SYMLINK_NAME);
    IoDeleteSymbolicLink(&symLink);

    if (g_DeviceObject != NULL)
    {
        IoDeleteDevice(g_DeviceObject);
        g_DeviceObject = NULL;
    }
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    UNICODE_STRING deviceName;
    UNICODE_STRING symLink;
    PDEVICE_OBJECT deviceObject = NULL;

    UNREFERENCED_PARAMETER(RegistryPath);

    RtlInitUnicodeString(&deviceName, LX_DEVICE_NAME);

    g_NtosBase = LxFindNtoskrnlBase(DriverObject);
    g_PsRegisterPicoProvider = LxFindKernelExport(L"PsRegisterPicoProvider");

    status = IoCreateDevice(DriverObject, 0, &deviceName, FILE_DEVICE_UNKNOWN,
                            FILE_DEVICE_SECURE_OPEN, FALSE, &deviceObject);
    if (!NT_SUCCESS(status))
    {
        return status;
    }

    RtlInitUnicodeString(&symLink, LX_SYMLINK_NAME);

    status = IoCreateSymbolicLink(&symLink, &deviceName);
    if (!NT_SUCCESS(status))
    {
        IoDeleteDevice(deviceObject);
        return status;
    }

    g_DeviceObject = deviceObject;

    DriverObject->MajorFunction[IRP_MJ_CREATE] = LxrunCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = LxrunCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = LxrunDeviceControl;
    DriverObject->DriverUnload = LxrunUnload;


    LxSelfTestFileAccess();

    return STATUS_SUCCESS;
}
