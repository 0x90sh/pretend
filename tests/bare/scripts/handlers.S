// Small kernels: each sets up its handlers, starts a program without rights that does wrong
// things, and writes down what the processor says about each of them. The log is at 0x200000.
// Used by door.py, which knows what has to stand there.

.text
.globl start, user, wait

#if defined(__aarch64__)
.macro slot to
    .balign 128
    b \to
.endm
start:
    adr x0, table
    msr vbar_el1, x0
    ldr x0, =0x300000
    msr sp_el0, x0
    ldr x0, =0x380000
    mov sp, x0
    ldr x19, =0x200000
    adr x0, user
    msr elr_el1, x0
    msr spsr_el1, xzr
    eret
user:
    svc #7
    brk #9
    udf #0
    msr vbar_el1, x0
    // the page tables do not have this one
    mov x2, #0x500000
    str x0, [x2]
    svc #99
.balign 2048
table:
.rept 8
    slot .
.endr
    slot wrong
    slot irq
    slot wrong
    slot wrong
wrong:
    mrs x10, esr_el1
    mrs x11, elr_el1
    mrs x12, far_el1
    mrs x13, spsr_el1
    stp x10, x11, [x19], #16
    stp x12, x13, [x19], #16
    lsr x14, x10, #26
    cmp x14, #0x15
    b.ne 1f
    and w14, w10, #0xffff
    cmp w14, #99
    b.ne 2f
    // now the program runs until an interrupt comes
    adr x11, wait
    msr spsr_el1, xzr
    msr elr_el1, x11
    b 2f
1:  add x11, x11, #4
    msr elr_el1, x11
2:  eret
wait:
    b wait
irq:
    mov x21, #0x77
    wfi
    b irq

#elif defined(__riscv)
#if __riscv_xlen == 64
#define STORE sd
#define N 8
#else
#define STORE sw
#define N 4
#endif
start:
    la t0, wrong
    csrw mtvec, t0
    li s3, 0x200000
    la t0, user
    csrw mepc, t0
    csrr t0, mstatus
    li t1, 0x1800
    not t1, t1
    and t0, t0, t1
    csrw mstatus, t0
    li t0, 0x80
    csrw mie, t0
    mret
user:
    ecall
    ebreak
    .4byte 0xffffffff
    csrw mtvec, x0
    li t2, 0x500000
    STORE x0, 0(t2)
wait:
    j wait
.balign 4
wrong:
    csrr t0, mcause
    csrr t1, mepc
    csrr t2, mtval
    csrr t3, mstatus
    STORE t0, 0(s3)
    STORE t1, N(s3)
    STORE t2, 2*N(s3)
    STORE t3, 3*N(s3)
    addi s3, s3, 4*N
    bltz t0, timer
    addi t1, t1, 4
    csrw mepc, t1
    lw t0, -4(t1)
    // the breakpoint is a short one
    andi t0, t0, 3
    li t1, 3
    beq t0, t1, 1f
    csrr t1, mepc
    addi t1, t1, -2
    csrw mepc, t1
1:  li t2, 0x500000
    mret
timer:
    wfi
    j timer

#elif defined(__mips__)
.set noreorder
.set noat
start:
    // on where a kernel stands
    lui $8, 0x8010
    addiu $9, $8, %lo(high)
    jr $9
    nop
high:
    addiu $9, $8, %lo(table)
    mtc0 $9, $15, 1
    lui $9, 0x10
    addiu $9, $9, %lo(user)
    mtc0 $9, $14
    lui $23, 0x8020
    // the program runs once the exception level is gone, line 5 may come
    li $8, 0x2013
    mtc0 $8, $12
    eret
user:
    syscall 7
    break 9
    .4byte 0x7c00003f
    mtc0 $0, $12
    // this page is not valid, and the store stands behind a jump
    lui $10, 0x50
    b 1f
    sw $0, 0($10)
1:  lui $11, 0x7fff
    add $11, $11, $11
wait:
    b wait
    nop
.balign 4096
table:
    // no entry: one that lies where it is asked for, 0x500000 is not valid
    mfc0 $26, $8
    srl $27, $26, 13
    sll $27, $27, 7
    lui $24, 0x50
    srl $26, $26, 13
    srl $24, $24, 13
    beq $26, $24, 1f
    nop
    ori $27, $27, 6
1:  mtc0 $27, $2
    ori $27, $27, 0x40
    mtc0 $27, $3
    mtc0 $0, $5
    tlbwr
    eret
.org table + 0x180
    mfc0 $26, $13
    mfc0 $27, $14
    sw $26, 0($23)
    sw $27, 4($23)
    mfc0 $24, $8
    mfc0 $25, $12
    sw $24, 8($23)
    sw $25, 12($23)
    addiu $23, $23, 16
    andi $24, $26, 0x7c
    beqz $24, 3f
    srl $26, $26, 31
    sll $26, $26, 2
    addu $27, $27, $26
    addiu $27, $27, 4
    mtc0 $27, $14
    eret
3:  li $21, 0x77
    wait
    b 3b
    nop

#elif defined(__powerpc__)
start:
#ifdef __powerpc64__
    // a tree for process 5, see door.py
    lis 3, 0x3f
    mtspr 464, 3
    li 3, 5
    mtspr 48, 3
    mfspr 3, 318
    oris 3, 3, 0x50
    mtspr 318, 3
#else
    // a block of 128 KB for the code, and a table of pages where nothing is
    lis 3, 0x10
    ori 4, 3, 3
    ori 5, 3, 2
    mtspr 528, 4
    mtspr 529, 5
    lis 3, 0x30
    mtspr 25, 3
#endif
    lis 23, 0x20
    lis 3, user@ha
    addi 3, 3, user@l
    mtspr 26, 3
    // a program, with translation, and interrupts may come
    li 4, 0x4030
    ori 4, 4, 0x8000
    mtspr 27, 4
#ifdef __powerpc64__
    rfid
#else
    rfi
#endif
user:
    sc
    trap
    .long 0
    mtmsr 3
    lis 10, 0x50
    stw 0, 0(10)
wait:
    b wait
.balign 256
table:
    // door.py puts this to every address where the processor goes
    mflr 24
    bcl 20, 31, 1f
1:  mflr 25
    mtlr 24
    mfspr 26, 26
    mfspr 27, 27
    mfspr 28, 19
    rlwinm 25, 25, 0, 16, 23
    stw 25, 0(23)
    stw 26, 4(23)
    stw 27, 8(23)
    stw 28, 12(23)
    addi 23, 23, 16
    cmpwi 25, 0x500
    beq 3f
    cmpwi 25, 0xc00
    beq 2f
    addi 26, 26, 4
    mtspr 26, 26
2:
#ifdef __powerpc64__
    rfid
#else
    rfi
#endif
3:  li 21, 0x77
    b 2b

#elif defined(__ARM_ARCH_7M__)
.syntax unified
.thumb
start:
    ldr r0, =process
    msr psp, r0
    movs r0, #3
    msr control, r0
    isb
    mov r1, #0x11
    mov r4, #0x200000
.thumb_func
user:
    svc #7
    udf #0
    mov r1, #0x22
.thumb_func
wait:
    b wait
.thumb_func
call:
    mrs r0, psp
    mov r2, lr
    mrs r3, ipsr
    stmia r4!, {r0, r2, r3}
    ldr r2, [r0, #24]
    stmia r4!, {r2}
    bx lr
.thumb_func
hard:
    push {r4, lr}
    mrs r0, psp
    ldr r2, [r0, #24]
    adds r2, #2
    str r2, [r0, #24]
    mrs r3, ipsr
    pop {r4, lr}
    stmia r4!, {r0, r2, r3}
    str lr, [r4], #4
    bx lr
.thumb_func
tick:
    mov r5, #0x77
    push {r5, lr}
    pop {r5, pc}
.pool
.space 256
process:
.balign 256
.globl table
table:
    .4byte 0x300000, start, 0, hard, 0, 0, 0, 0, 0, 0, 0, call, 0, 0, 0, tick

#else
.syntax unified
.arm
start:
    adr r0, table
    mcr p15, 0, r0, c12, c0, 0
    ldr r4, =0x200000
    // each mode has its own stack
    cps #0x12
    ldr sp, =0x310000
    cps #0x1f
    ldr sp, =0x300000
    adr lr, user
    cps #0x13
    adr lr, user
    mov r0, #0x10
    msr spsr_cxsf, r0
    movs pc, lr
.balign 4
user:
    svc #7
    bkpt #9
    udf #0
    mov r2, #0x500000
    str r0, [r2]
wait:
    b wait
.balign 32
table:
    b .
    b undef
    b call
    b fetch
    b data
    b .
    b irq
    b .
.macro say n
    mov r5, #\n
    mrs r6, spsr
    mrs r7, cpsr
    mov r8, lr
    stmia r4!, {r5, r6, r7, r8}
.endm
undef:
    say 1
    movs pc, lr
call:
    say 2
    movs pc, lr
fetch:
    say 3
    mrc p15, 0, r5, c5, c0, 1
    str r5, [r4], #4
    movs pc, lr
data:
    say 4
    mrc p15, 0, r5, c5, c0, 0
    mrc p15, 0, r6, c6, c0, 0
    stmia r4!, {r5, r6}
    subs pc, lr, #4
irq:
    mov r9, #0x77
    subs pc, lr, #4
.pool
#endif
