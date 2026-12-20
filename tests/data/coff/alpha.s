	.text
	.globl	start
	.ent	start
start:
	lda	$sp,-16($sp)
	stq	$26,0($sp)
	ldah	$1,2($31)
	addq	$16,$17,$0
	beq	$0,1f
	bsr	$26,helper
1:	ldq	$26,0($sp)
	lda	$sp,16($sp)
	ret	$31,($26),1
	.end	start
helper:
	ret	$31,($26),1
	.data
	.globl	counter
counter:
	.quad	42
