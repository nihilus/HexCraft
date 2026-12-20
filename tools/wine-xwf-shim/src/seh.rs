//! Crash containment for plugin entry callbacks.
//!
//! A plugin written in MSVC C++ may throw a C++ exception (or fault)
//! out of `XT_Init`/`XT_Prepare`/`XT_ProcessItem[Ex]`/`XT_Finalize`.
//! Unwinding that through Rust frames aborts the whole shim
//! ("Rust cannot catch foreign exceptions"), losing the run and its
//! pending protocol exchange — observed with XT_Clees4All under
//! `XT_ACTION_RVS`. The vendor host is an MSVC program whose frames
//! the exception can unwind through; the shim's cannot.
//!
//! Instead, entry callbacks are invoked through a small assembly
//! trampoline while a vectored exception handler is armed for the
//! calling thread. If a C++ EH exception (`0xE06D7363`) or an access
//! violation escapes the plugin, the handler redirects the context
//! to a landing pad that restores the trampoline's entry stack
//! pointer and returns a default value, flagged as thrown. Other
//! threads and other exception codes are left to search normally.

#![cfg_attr(not(windows), allow(dead_code))]

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

static ARMED: AtomicBool = AtomicBool::new(false);
static ARMED_THREAD: AtomicU32 = AtomicU32::new(0);

#[cfg(windows)]
core::arch::global_asm!(
    r#"
    .text
    .globl hexcraft_call4
hexcraft_call4:
    mov [rip + HC_SAVED_RSP_ASM], rsp
    mov r10, rcx
    mov rax, [rsp + 40]
    mov rcx, rdx
    mov rdx, r8
    mov r8, r9
    mov r9, rax
    sub rsp, 40
    call r10
    add rsp, 40
    ret
    .globl hexcraft_landing
hexcraft_landing:
    mov rax, 1
    mov [rip + HC_THROWN_ASM], rax
    xor eax, eax
    mov rsp, [rip + HC_SAVED_RSP_ASM]
    ret
    .data
    .globl HC_SAVED_RSP_ASM
HC_SAVED_RSP_ASM: .quad 0
    .globl HC_THROWN_ASM
HC_THROWN_ASM: .quad 0
    "#
);

#[cfg(windows)]
unsafe extern "C" {
    fn hexcraft_call4(function: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> i64;
    fn hexcraft_landing();
    static mut HC_SAVED_RSP_ASM: usize;
    static mut HC_THROWN_ASM: usize;
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentThreadId() -> u32;
    fn RtlAddVectoredExceptionHandler(first: u32, handler: usize) -> *mut c_void;
}

/// Exception code of a thrown MSVC C++ exception (`'msc.'`).
const EXCEPTION_CPP_EH: u32 = 0xE06D_7363;
/// Exception code of a thrown MinGW GCC C++ exception (`' GCC'`),
/// used by GCC-built plugins such as XT_Clees4All.
const EXCEPTION_CPP_EH_GCC: u32 = 0x2047_4343;
/// Access violation.
const EXCEPTION_ACCESS_VIOLATION: u32 = 0xC000_0005;
/// `EXCEPTION_CONTINUE_EXECUTION`.
const CONTINUE_EXECUTION: i32 = -1;
/// `EXCEPTION_CONTINUE_SEARCH`.
const CONTINUE_SEARCH: i32 = 0;

/// Offsets of `Rsp`/`Rip` in the x86-64 `CONTEXT` record.
const CONTEXT_RSP_OFFSET: usize = 0x98;
const CONTEXT_RIP_OFFSET: usize = 0xF8;

#[cfg(windows)]
unsafe extern "system" fn vectored_handler(info: *mut c_void) -> i32 {
    if !ARMED.load(Ordering::Relaxed) {
        return CONTINUE_SEARCH;
    }
    if unsafe { GetCurrentThreadId() } != ARMED_THREAD.load(Ordering::Relaxed) {
        return CONTINUE_SEARCH;
    }
    // EXCEPTION_POINTERS { ExceptionRecord*, ContextRecord* }
    let record = unsafe { *(info as *const *const u8) };
    let code = unsafe { *(record as *const u32) };

    if code != EXCEPTION_CPP_EH
        && code != EXCEPTION_CPP_EH_GCC
        && code != EXCEPTION_ACCESS_VIOLATION
    {
        return CONTINUE_SEARCH;
    }
    let context = unsafe { *((info as *const *const u8).add(size_of::<usize>())) } as *mut u8;
    let saved_rsp = unsafe { HC_SAVED_RSP_ASM };
    if saved_rsp == 0 {
        return CONTINUE_SEARCH;
    }
    unsafe {
        *(context.add(CONTEXT_RIP_OFFSET) as *mut usize) = hexcraft_landing as *const () as usize;
        *(context.add(CONTEXT_RSP_OFFSET) as *mut usize) = saved_rsp;
    }
    CONTINUE_EXECUTION
}

/// Install the vectored handler once. Safe to call repeatedly.
pub fn install() {
    #[cfg(windows)]
    {
        static INSTALLED: AtomicBool = AtomicBool::new(false);
        if !INSTALLED.swap(true, Ordering::Relaxed) {
            unsafe {
                RtlAddVectoredExceptionHandler(1, vectored_handler as *const () as usize);
            }
        }
    }
}

/// Call a four-argument plugin entry callback, containing any C++
/// exception or access violation it throws on this thread.
///
/// Returns the callback's `rax` value (0 when contained) and whether
/// an exception was contained.
pub fn call_plugin4(
    function: usize,
    arg1: usize,
    arg2: usize,
    arg3: usize,
    arg4: usize,
) -> (i64, bool) {
    #[cfg(windows)]
    {
        install();
        ARMED_THREAD.store(unsafe { GetCurrentThreadId() }, Ordering::Relaxed);
        unsafe { HC_THROWN_ASM = 0 };
        ARMED.store(true, Ordering::Relaxed);
        let value = unsafe { hexcraft_call4(function, arg1, arg2, arg3, arg4) };
        ARMED.store(false, Ordering::Relaxed);
        (value, unsafe { HC_THROWN_ASM } != 0)
    }
    #[cfg(not(windows))]
    {
        let _ = (function, arg1, arg2, arg3, arg4);
        (0, false)
    }
}
