	.text
	.globl start
start:
	mflr 0
	add 3,3,4
	blr
	.data
	.globl counter
counter:
	.long 42
