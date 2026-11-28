# W5-A export. The caller supplies signed 32-bit a and b in ECX and EDX.
rea_fixture_eval:
    cmp ecx, 7
    jl below
    lea eax, [rcx + rcx*2]
    add eax, edx
    ret
below:
    lea eax, [rcx + rcx*2]
    sub eax, edx
    ret
