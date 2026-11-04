# v5 independent watchpoint acceptance fixture. No existing fixture is changed.
# The NOP after initialization lets the engine finish its INT3 restore step
# before the one pure memory load. No write to the cell occurs after arming r.
.global rea_fixture_cell, rea_fixture_read_pause, rea_fixture_load, rea_fixture_after
.seh_proc rea_fixture_eval
rea_fixture_eval:
    .seh_endprologue
    nop
    mov dword ptr [rip+rea_fixture_cell], 0x12345678
rea_fixture_read_pause:
    nop
rea_fixture_load:
    mov eax, [rip+rea_fixture_cell]
rea_fixture_after:
    ret
.seh_endproc
.data
.p2align 3
rea_fixture_cell:
    .long 0
    .long 0
.text
