SECTIONS {
    . = 0x08000000;
    .text : { *(.vectors) *(.text*) *(.rodata*) }
    . = 0x20000000;
    .bss : { *(.data*) *(.bss*) }
    /DISCARD/ : { *(.ARM.exidx*) }
}
