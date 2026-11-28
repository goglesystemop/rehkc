# W5-B reviewed x64 call chain; .seh metadata for the two non-leaf frames.
.global rea_fixture_A, rea_fixture_B, rea_fixture_cell
.seh_proc rea_fixture_eval
rea_fixture_eval:
    sub rsp, 40
    .seh_stackalloc 40
    .seh_endprologue
    call rea_fixture_A
    add rsp, 40
    ret
.seh_endproc
.p2align 4, 0x90
.seh_proc rea_fixture_A
rea_fixture_A:
    sub rsp, 40
    .seh_stackalloc 40
    .seh_endprologue
    call rea_fixture_B
    add rsp, 40
    ret
.seh_endproc
.p2align 4, 0x90
.seh_proc rea_fixture_B
rea_fixture_B:
    .seh_endprologue
    cmp ecx, 7
    jl below_advanced
    lea eax, [rcx+rcx*2]
    add eax, edx
    jmp store_advanced
below_advanced:
    lea eax, [rcx+rcx*2]
    sub eax, edx
store_advanced:
    mov [rip+rea_fixture_cell], eax
    mov eax, [rip+rea_fixture_cell]
    mov r9d, 64
loop_advanced:
    add eax, 1
    sub eax, 1
    dec r9d
    jne loop_advanced
    ret
.seh_endproc
.data
.p2align 3
rea_fixture_cell:
    .long 0x12345678
    .long 0
.text
