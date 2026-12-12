; Indirect syscall stub for x64.
;
; Invokes a Windows system call via the 'syscall; ret' gadget in ntdll
; rather than executing `syscall` directly from our own .text. The
; return address pushed onto the stack by our caller points back into
; our code, but the gadget's `ret` is what consumes it — and the
; `syscall` instruction itself sees a return address (the gadget's
; `ret` instruction) inside ntdll, defeating stack-walk checks that
; look for syscall callers in non-image memory.
;
; C signature (Win64):
;   NTSTATUS NTAPI IndirectSyscall5(
;     PVOID  arg1,    ; RCX  — syscall arg1 (moved to R10)
;     PVOID  arg2,    ; RDX  — syscall arg2 (already in place)
;     PVOID  arg3,    ; R8   — syscall arg3 (already in place)
;     PVOID  arg4,    ; R9   — syscall arg4 (already in place)
;     PVOID  arg5,    ; [rsp+028h] — syscall arg5 (already in place)
;     DWORD  ssn,     ; [rsp+030h] — syscall service number → EAX
;     PVOID  gadget    ; [rsp+038h] — address of 'syscall; ret' in ntdll
;   )
;
; RSP is unchanged across the jmp, so the gadget's `ret` pops our
; caller's return address off [rsp] and the kernel's syscall reads
; args 5+ from [rsp+028h] exactly as the canonical ntdll stub would.

.code

PUBLIC IndirectSyscall5
PUBLIC IndirectSyscall6
PUBLIC IndirectSyscall11

IndirectSyscall5 PROC
    mov     r10, rcx
    mov     eax, DWORD PTR [rsp+030h]
    jmp     QWORD PTR [rsp+038h]
IndirectSyscall5 ENDP

; 6-arg syscalls (NtAllocateVirtualMemory). ssn [rsp+038h], gadget [rsp+040h].
IndirectSyscall6 PROC
    mov     r10, rcx
    mov     eax, DWORD PTR [rsp+038h]
    jmp     QWORD PTR [rsp+040h]
IndirectSyscall6 ENDP

; 11-arg syscalls (NtCreateThreadEx). ssn [rsp+060h], gadget [rsp+068h].
IndirectSyscall11 PROC
    mov     r10, rcx
    mov     eax, DWORD PTR [rsp+060h]
    jmp     QWORD PTR [rsp+068h]
IndirectSyscall11 ENDP

END
