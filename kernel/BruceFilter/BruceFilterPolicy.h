#pragma once

//
// The minifilter's decisions as pure functions: no kernel calls, no locks, no allocation.
// The same source builds into the driver and into the user-mode tests under test\, so
// what the tests prove is what the kernel runs. Callers include the platform headers
// (fltKernel.h or windows.h) and BruceFilter.h first.
//

#define BRUCE_NO_MATCH 0xFFFFFFFEu   // distinct from BRUCE_ANY_PREFIX

typedef struct _BRUCE_POLICY {
    BOOLEAN Blocking;
    ULONG   PrefixCount;
    ULONG   TrustedCount;
    USHORT  PrefixChars[BRUCE_MAX_ENTRIES];
    USHORT  TrustedChars[BRUCE_MAX_TRUSTED];
    ULONG   TrustedPrefix[BRUCE_MAX_TRUSTED];     // fragment index, or BRUCE_ANY_PREFIX
    WCHAR   Prefix[BRUCE_MAX_ENTRIES][BRUCE_MAX_PATH];
    WCHAR   Trusted[BRUCE_MAX_TRUSTED][BRUCE_MAX_PATH];
} BRUCE_POLICY, *PBRUCE_POLICY;

typedef enum _BRUCE_APPLY_RESULT {
    BruceApplyOk      = 0,
    BruceApplyInvalid = 1,   // malformed entry; nothing changed
    BruceApplyFull    = 2,   // table full; nothing changed
    BruceApplyUnknown = 3    // not a policy command
} BRUCE_APPLY_RESULT;

// Mirror of FILE_RENAME_INFORMATION and FILE_LINK_INFORMATION, which share this layout.
// The driver checks the offsets against the real structs at compile time.
typedef struct _BRUCE_LINK_INFO {
    ULONG  Flags;            // ReplaceIfExists in the original classes, Flags in the Ex ones
    HANDLE RootDirectory;
    ULONG  FileNameLength;   // bytes
    WCHAR  FileName[1];
} BRUCE_LINK_INFO;

// Index of the first guarded fragment found anywhere in the path (case-insensitive), or
// BRUCE_NO_MATCH. The guarded directory itself (no trailing separator) matches as well, and
// a stream on the last name (Dir::$INDEX_ALLOCATION) does not hide it.
ULONG BrucePolicyMatch(_In_ const BRUCE_POLICY* Policy, _In_reads_(Chars) const WCHAR* Path, _In_ SIZE_T Chars);

// For a directory being renamed: the fragment it would carry away, because the directory's
// trailing components begin that fragment (...\Google\Chrome begins \google\chrome\user data\),
// or BRUCE_NO_MATCH. A stream or trailing separator on the last name is ignored here too.
ULONG BrucePolicyMatchAncestor(_In_ const BRUCE_POLICY* Policy, _In_reads_(Chars) const WCHAR* Path, _In_ SIZE_T Chars);

// The same question, answered match by match: a folder's name can begin several fragments, or
// one fragment in two places. *Cursor starts at 0 and moves past each match. Rest receives the
// part of the fragment below the directory, without a separator at either end (empty when the
// directory is the whole store), so the driver can look whether the store is really in there.
ULONG BrucePolicyNextAncestor(_In_ const BRUCE_POLICY* Policy, _In_reads_(Chars) const WCHAR* Path, _In_ SIZE_T Chars,
    _Inout_ ULONG* Cursor, _Out_writes_(BRUCE_MAX_PATH) WCHAR* Rest, _Out_ USHORT* RestChars);

// TRUE when Image is exactly a trusted image for this fragment or for every fragment.
BOOLEAN BrucePolicyIsTrusted(_In_ const BRUCE_POLICY* Policy, _In_ ULONG PrefixIndex,
    _In_reads_(Chars) const WCHAR* Image, _In_ SIZE_T Chars);

// TRUE when a path component could be an 8.3 alias (USERDA~1), which hides guarded words
// until the name is normalized.
BOOLEAN BrucePolicyMayHaveShortName(_In_reads_(Chars) const WCHAR* Path, _In_ SIZE_T Chars);

// IRP_MJ_CREATE's Options: the disposition in the top byte, the create options below it.
#define BRUCE_DISPOSITION_SUPERSEDE    0u
#define BRUCE_DISPOSITION_CREATE       2u
#define BRUCE_DISPOSITION_OPEN_IF      3u
#define BRUCE_DISPOSITION_OVERWRITE    4u
#define BRUCE_DISPOSITION_OVERWRITE_IF 5u
#define BRUCE_OPTION_DELETE_ON_CLOSE   0x00001000u

// TRUE when the open itself empties, replaces or deletes a file that exists. Cancelling such an
// open afterwards does not bring the contents back, so it has to be refused beforehand or not
// at all.
BOOLEAN BrucePolicyOpenDestroys(_In_ ULONG CreateOptions);

// TRUE when the open makes a file, a folder or a stream that is not there yet. Cancelling such an
// open afterwards leaves the new, empty item behind. Taking it away again is not an option: a file
// and a stream made by one open cannot be told from a stream added to a file that was there, and a
// new file that is marked read-only cannot be deleted.
BOOLEAN BrucePolicyOpenCreates(_In_ ULONG CreateOptions);

// Applies one staged-policy command (clear, add fragment, add trusted image).
BRUCE_APPLY_RESULT BrucePolicyApply(_Inout_ BRUCE_POLICY* Staged, _In_ const BRUCE_MESSAGE* Message);

// Copies the staged policy over the live one, keeping the live blocking flag.
VOID BrucePolicyCommit(_Inout_ BRUCE_POLICY* Live, _In_ const BRUCE_POLICY* Staged);

// Validates a rename or link buffer and returns its target name. FALSE when the buffer is
// too short for the name it claims to hold.
BOOLEAN BrucePolicyReadLinkTarget(_In_reads_bytes_(Length) const VOID* Buffer, _In_ ULONG Length,
    _Out_ HANDLE* RootDirectory, _Outptr_result_maybenull_ const WCHAR** Name, _Out_ ULONG* NameBytes);

// ------------------------------------------------------------------ process guard
//
// Handle callbacks (BruceProcessGuard.c) take away the dangerous access bits of a handle to a
// process whose image is trusted for a store, unless the process asking is trusted for the
// same stores. The numbers are the documented access rights, spelled out so the kernel and
// the user-mode tests agree on them; the tests compare each with the SDK's constant.
//
// Taken from a process handle: the ways into a trusted process that never open its files.
#define BRUCE_PROCESS_CREATE_THREAD   0x0002   // remote thread
#define BRUCE_PROCESS_VM_OPERATION    0x0008   // VirtualProtectEx, WriteProcessMemory
#define BRUCE_PROCESS_VM_WRITE        0x0020   // WriteProcessMemory
#define BRUCE_PROCESS_DUP_HANDLE      0x0040   // DuplicateHandle: the browser's own open file handles
#define BRUCE_PROCESS_CREATE_PROCESS  0x0080   // parent for a child that inherits its handles
#define BRUCE_PROCESS_SET_INFORMATION 0x0200   // debug object, token, instrumentation callback
#define BRUCE_PROCESS_SUSPEND_RESUME  0x0800   // suspend, resume, attach a debugger
#define BRUCE_PROCESS_STRIP \
    (BRUCE_PROCESS_CREATE_THREAD | BRUCE_PROCESS_VM_OPERATION | BRUCE_PROCESS_VM_WRITE | \
     BRUCE_PROCESS_DUP_HANDLE | BRUCE_PROCESS_CREATE_PROCESS | BRUCE_PROCESS_SET_INFORMATION | \
     BRUCE_PROCESS_SUSPEND_RESUME)
// Kept: PROCESS_TERMINATE (a hung browser must stay killable), PROCESS_VM_READ and the query
// rights (monitors, task managers and the agent's memory scan need them, and the documented
// list of rights a callback may remove does not include VM_READ), SET_QUOTA, SYNCHRONIZE.

#define BRUCE_THREAD_SUSPEND_RESUME      0x0002
#define BRUCE_THREAD_SET_CONTEXT         0x0010   // APC injection, thread hijack
#define BRUCE_THREAD_SET_INFORMATION     0x0020
#define BRUCE_THREAD_DIRECT_IMPERSONATION 0x0200
#define BRUCE_THREAD_STRIP \
    (BRUCE_THREAD_SUSPEND_RESUME | BRUCE_THREAD_SET_CONTEXT | BRUCE_THREAD_SET_INFORMATION | \
     BRUCE_THREAD_DIRECT_IMPERSONATION)

// The two handles of a process start: the one process handle and the one thread handle that the
// system makes for the creating thread before CreateProcess returns. CreateProcess itself then
// allocates and writes memory in the new process through the first and resumes its first thread
// through the second, so a start fails if either loses a right. Each is let through once.
#define BRUCE_START_PROCESS_HANDLE 0x1
#define BRUCE_START_THREAD_HANDLE  0x2

// A request that names no right: the system may resolve these after the callback ran, so
// they are replaced by the explicit rights that survive (all access minus the stripped ones).
#define BRUCE_ACCESS_GENERIC_ALL      0x10000000u
#define BRUCE_ACCESS_GENERIC_WRITE    0x40000000u
#define BRUCE_ACCESS_MAXIMUM_ALLOWED  0x02000000u
#define BRUCE_ACCESS_ALL              0x001FFFFFu   // PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS (Vista and later)

// Bit p is set when the image is trusted for fragment p; an image trusted for every fragment
// has every bit of the live policy's fragments set. Zero: trusted for nothing, not protected.
ULONGLONG BrucePolicyTrustMask(_In_ const BRUCE_POLICY* Policy, _In_reads_(Chars) const WCHAR* Image, _In_ SIZE_T Chars);

typedef struct _BRUCE_HANDLE_REQUEST {
    BOOLEAN   IsThread;        // the target is a thread (of the process whose trust is TargetTrust)
    BOOLEAN   KernelHandle;
    BOOLEAN   SameProcess;     // the process that gets the handle is the target's own process
    BOOLEAN   ReceiverExempt;  // System, a protected process, the agent
    BOOLEAN   StartHandle;     // one of the two handles of the target's own start (BruceGuardIsStartHandle)
    ULONGLONG TargetTrust;     // BrucePolicyTrustMask of the target process's image
    ULONGLONG ReceiverTrust;   // the same for the process that gets the handle (0 when unknown)
    ACCESS_MASK Desired;
} BRUCE_HANDLE_REQUEST;

// TRUE when a request is one of the start handles still waited for. Pending holds the
// BRUCE_START_* bits of the target that have not been used; the caller clears *Used from it, so
// a second handle of the same kind is judged like anyone's. A duplicate never counts: the
// system makes the start handles, it does not copy them.
BOOLEAN BruceGuardIsStartHandle(_In_ ULONG Pending, _In_ BOOLEAN IsThread, _In_ BOOLEAN Duplicate,
    _In_ BOOLEAN ByStartingThread, _Out_ ULONG* Used);

// The access the handle may have: Desired, less the stripped rights when the target is
// protected and the receiver is neither the target, exempt, nor trusted for every store the
// target is trusted for, and the handle is not one of the target's own start. Never adds a
// right the caller did not ask for, except that a request for all or maximum access becomes
// the explicit rights that survive.
ACCESS_MASK BruceGuardAccess(_In_ const BRUCE_HANDLE_REQUEST* Request);

// FALSE when the request holds none of the rights the guard removes (and no wildcard), so a
// callback can leave at once without looking anything up. Most handle requests do exactly that.
BOOLEAN BruceGuardCares(_In_ BOOLEAN IsThread, _In_ ACCESS_MASK Desired);
