# Windows x64 fixture. Read 1-byte commands from the owned stdin pipe.
# P runs the known arithmetic and writes a little-endian int32 to stdout.
# Q exits normally. EOF or invalid input exits 3. No network or file access.
.intel_syntax noprefix
.text
.global rea_fixture_entry, rea_fixture_eval
rea_fixture_eval:
    lea eax, [rcx + rcx*2]
    add eax, edx
    ret
    .p2align 4, 0x90
rea_fixture_entry:
    sub rsp, 104
    mov ecx, -10
    call GetStdHandle
    mov [rsp+48], rax
    mov ecx, -11
    call GetStdHandle
    mov [rsp+56], rax
    mov dword ptr [rsp+64], 0
again:
    mov rcx, [rsp+48]
    lea rdx, [rsp+68]
    mov r8d, 1
    lea r9, [rsp+72]
    mov qword ptr [rsp+32], 0
    call ReadFile
    test eax, eax
    jz failed
    cmp dword ptr [rsp+72], 1
    jne failed
    cmp byte ptr [rsp+68], 'Q'
    je done
 .ifdef W3D
    cmp byte ptr [rsp+68], 'V'
    je validation
 .endif
    cmp byte ptr [rsp+68], 'P'
    jne failed
    mov eax, [rsp+64]
    cmp eax, 4
    jae failed
    lea rdx, [rip+inputs]
    mov ecx, [rdx+rax*8]
    mov edx, [rdx+rax*8+4]
    call rea_fixture_eval
 .ifndef W3D
    mov [rsp+76], eax
 .endif
    inc dword ptr [rsp+64]
 .ifdef W3D
    jmp output
validation:
    mov rcx, [rsp+48]
    lea rdx, [rsp+80]
    mov r8d, 8
    lea r9, [rsp+72]
    mov qword ptr [rsp+32], 0
    call ReadFile
    test eax, eax
    jz failed
    cmp dword ptr [rsp+72], 8
    jne failed
    mov ecx, [rsp+80]
    mov edx, [rsp+84]
    call rea_fixture_eval
output:
    mov [rsp+76], eax
 .endif
    mov rcx, [rsp+56]
    lea rdx, [rsp+76]
    mov r8d, 4
    lea r9, [rsp+72]
    mov qword ptr [rsp+32], 0
    call WriteFile
    test eax, eax
    jz failed
    cmp dword ptr [rsp+72], 4
    jne failed
    jmp again
done:
    xor ecx, ecx
    call ExitProcess
failed:
    mov ecx, 3
    call ExitProcess
.section .rdata,"dr"
.p2align 3
inputs:
    .long 1,4,7,3,11,2,13,6
 .ifdef W3D
    # A real relocation allows Windows to move the image under ASLR.
    .quad rea_fixture_eval
 .endif
