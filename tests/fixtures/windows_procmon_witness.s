.intel_syntax noprefix
.text
.global rea_witness, DllMain
rea_witness:
    mov eax, 0x12345678
    ret
DllMain:
    mov eax, 1
    ret
