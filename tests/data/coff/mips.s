	.set	noreorder
	.text
	.globl	start
	.ent	start
start:
	addiu	$sp,$sp,-24
	sw	$ra,20($sp)
	lui	$t0,0x1234
	ori	$t0,$t0,0x5678
	addu	$v0,$a0,$a1
	beqz	$v0,1f
	nop
	jal	helper
	sll	$v0,$v0,2
1:	lw	$ra,20($sp)
	jr	$ra
	addiu	$sp,$sp,24
	.end	start
helper:
	jr	$ra
	nop
	.data
	.globl	counter
counter:
	.word	42
