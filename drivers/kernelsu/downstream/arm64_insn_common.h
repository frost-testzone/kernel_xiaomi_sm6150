// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: 2026, 2027 \x
/*
 * This file is a downstream extension and NOT affiliated, endorsed by,
 * or maintained by the official KernelSU developers.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 */
#ifndef __H_ARM64_INSN_COMMON
#define __H_ARM64_INSN_COMMON

#include <linux/mm.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/vmalloc.h>
#include <asm/insn.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
#include <asm/text-patching.h>
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)
#include <asm/patching.h>
#endif

#if !defined(__aarch64__)
static_assert(1 == 0, "ARM64 only!");
#endif

#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
static_assert(1 == 0, "LE only!");
#endif

/**
 *  arm64_insn_common - common helpers for aarch64 insn encdoig/decoding
 *
 *  currently has:
 *	- aarch64_insn_patch_text_nosync abstractions
 * 	- b, bl and adrp encode/decode/resolve
 *
 *  tested to work on:
 *	- 3.10 ~ mainline (as of 7.4~)
 *
 *  Changelog:
 *	- init, move shit here (261211)
 */
#if 1 // wip
static int arm64_patch_text_nosync_vmap(void *addr_in, u32 insn)
{
	uintptr_t addr = (uintptr_t)addr_in;
	uintptr_t base = addr & PAGE_MASK;
	uintptr_t offset = addr & ~PAGE_MASK;

	struct page *page;
	if (is_module_address(base) && is_vmalloc_addr((void *)base))
		page = vmalloc_to_page((void *)base);
	else
		page = phys_to_page(__pa(base));
	if (!page)
		return -EFAULT;

	void *writable_addr = vmap(&page, 1, VM_MAP, PAGE_KERNEL);
	if (!writable_addr)
		return -ENOMEM;

	u32 *target = (u32 *)((uintptr_t)writable_addr + offset);
	WRITE_ONCE(*target, insn);

	vunmap(writable_addr);
	smp_mb();

	__clear_cache_range(addr_in, 4);
	return 0;
}
#define aarch64_insn_patch_text_nosync arm64_patch_text_nosync_vmap
#endif

// custom abstractions for aarch64_insn_patch_text_nosync
static int arm64_insn_patch_text_multi(void *addrs[], u32 insns[], int cnt)
{
	int res = 0;
	for (int i = 0; i < cnt; i++) {
		res = aarch64_insn_patch_text_nosync(addrs[i], insns[i]);
		if (res) break;
	}
	return res;
}

static int arm64_insn_patch_text_stop_machine(void *data)
{
	struct patch_args { void *addrs_p; void *insns_p; int cnt; };
	struct patch_args *args = data;
	return arm64_insn_patch_text_multi(args->addrs_p, args->insns_p, args->cnt);
}

static int arm64_insn_patch_text(void *addrs[], u32 insns[], int cnt)
{
	if (cnt <= 0)
		return -EINVAL;

	if (cnt == 1) {
		int ret = aarch64_insn_patch_text_nosync(addrs[0], insns[0]);
		kick_all_cpus_sync();
		return ret;
	}

	// illegal context, works fine in practice, we'll keep it.
	// check if already in stop_machine
	if (irqs_disabled() && !preemptible() && (current->flags & PF_KTHREAD))
		return arm64_insn_patch_text_multi(addrs, insns, cnt);

	struct patch_args { void *addrs_p; void *insns_p; int cnt; };
	struct patch_args args = {
		.addrs_p = (void *)addrs,
		.insns_p = (void *)insns,
		.cnt = cnt
	};
	return stop_machine(arm64_insn_patch_text_stop_machine, (void *)&args, nullptr);
}

// https://support.arm.com/documentation/ddi0602/2022-12/Base-Instructions/B--Branch-
// https://support.arm.com/documentation/ddi0602/2022-12/Base-Instructions/BL--Branch-with-Link-
/**
 * B/BL encoding (uint32_t):
 *   31 | 30 29 28 27 26 | 25 ........... 0
 *    x |  0  0  1  0  1 |	imm26
 *
 * - 31, 1 for bl, 0 for b
 * - so max distance is 2^25 * 4, signed 26bits imm per insn size, then trim last insn
 */
#define ARM64_INSN_SIZE	4
#define ARM64_BRANCH_MAX_DELTA ((1LL << 25) * 4 - 4)

union arm64_branch {
	uint32_t raw;
	struct {
		uint32_t imm	:26;	// imm26		[25:0]
		uint32_t op2	: 5;	// xxxxx		[30:26], 00101
		uint32_t op1	: 1;	// x			[31], 1 = bl, 0 = b
	};
};

/**
 * these work 1:1 to kernel's API
 * arm64_insn_is_b		aarch64_insn_is_b 
 * arm64_insn_is_bl		aarch64_insn_is_bl 
 * arm64_get_branch_offset	aarch64_get_branch_offset 
 * arm64_insn_gen_branch_imm	aarch64_insn_gen_branch_imm
 */
static bool arm64_insn_is_b(uint32_t insn)
{
	union arm64_branch branch = { .raw = insn };
	if (branch.op1 != 0b0) return false;
	if (branch.op2 != 0b00101) return false;
	return true;
}

static bool arm64_insn_is_bl(uint32_t insn)
{
	union arm64_branch branch = { .raw = insn };
	if (branch.op1 != 0b1) return false;
	if (branch.op2 != 0b00101) return false;
	return true;
}

static int32_t arm64_get_branch_offset(uint32_t insn)
{
	union arm64_branch branch = { .raw = insn };
	int32_t imm26 = branch.imm;

	if (imm26 & (1U << 25))
		imm26 = imm26 - (1 << 26);

	return imm26 * ARM64_INSN_SIZE;
}

#define	AARCH64_INSN_BRANCH_NOLINK	0
#define	AARCH64_INSN_BRANCH_LINK	1
static uint32_t	arm64_insn_gen_branch_imm(uintptr_t pc, uintptr_t target, int type)
{
	union arm64_branch new_insn = { .op2 = 0b00101 };
	switch (type) {
	case AARCH64_INSN_BRANCH_LINK:
		new_insn.op1 = 0b1;
		break;
	case AARCH64_INSN_BRANCH_NOLINK:
		new_insn.op1 = 0b0;
		break;
	default: // trap
		return 0xD4200000;
	}

	// now create the imm26, target - pc
	int64_t offset = (int64_t)target - (int64_t)pc;
	if (offset & 0x3)
		return 0xD4200000;

	// this is prechecked by caller, we keep it for future use
	if (offset < -ARM64_BRANCH_MAX_DELTA || offset >= ARM64_BRANCH_MAX_DELTA)
		return 0xD4200000;

	union arm64_branch mask = { .raw = ~0U };

	uint32_t imm26 = (uint32_t)(offset / ARM64_INSN_SIZE);
	imm26 = imm26 & mask.imm;

	new_insn.imm = imm26;
	return new_insn.raw;
}

/**
 * ADRP encoding (uint32_t):
 *   31 | 30 29 | 28 27 26 25 24 | 23 ......... 5 | 4 3 2 1 0
 *    1 | immlo |  1  0  0  0  0 |     immhi      |    Rd
 *
 * - so max distance is 2^20 * 4096, signed 21bits imm per 4096, then cut last pages
 * - adrp encoding is split to two sections, immlo, 30:29, immhi, 23:5
 */
#define ARM64_ADRP_MAX_DELTA ((1LL << 20) * 4096LL - 4096LL)
union arm64_adrp {
	uint32_t raw;
	struct {
		uint32_t rd	: 5;	// yyyyy		[4:0]
		uint32_t immhi	:19;	// 1111111111111111111	[23:5]
		uint32_t op2	: 5;	// xxxxx		[28:24]
		uint32_t immlo	: 2;	// 11			[30:29]
		uint32_t op1	: 1;	// x			[31]
	};
};

// 1:1 to aarch64_insn_is_adrp
static bool arm64_insn_is_adrp(uint32_t insn)
{
	union arm64_adrp adrp = { .raw = insn };
	if (adrp.op1 != 0b1) return false;
	if (adrp.op2 != 0b10000) return false;
	return true;
}

/**
 * different to aarch64_insn_adrp_set_offset / aarch64_insn_adrp_get_offset
 * works in full s64, accepts and generates s33 offset instead of s32
 *
 * caller is responsible for range checks before insn gen!
 */
static uint32_t arm64_insn_adrp_set_offset(uint32_t insn, int64_t offset)
{
	// ub but we don't care on rollover
	uint32_t page = (uint32_t)(offset >> 12);
	union arm64_adrp new_insn = { .raw = insn };

	// implicit trick
	// new_insn.immlo = page;
	// new_insn.immhi = (page >> 2);

	union arm64_adrp mask = { .raw = ~0U };
	new_insn.immlo = page & mask.immlo;		// 2 bits [1:0]
	new_insn.immhi = (page >> 2) & mask.immhi;	// 19 bits [20:2]

	// pr_info("%s: insn: 0x%lx offset: 0x%lx new_insn: 0x%lx\n", __func__, insn, offset, new_insn.raw);
	return new_insn.raw;
}

static int64_t arm64_insn_adrp_get_offset(uint32_t insn)
{
	union arm64_adrp adrp = { .raw = insn };

	uint32_t imm21 = (adrp.immhi << 2);
	imm21 = imm21 | adrp.immlo;

	int64_t offset = (int64_t)imm21;

	// now check bit 20 (23 on insn) for direction
	if (offset & (1U << 20))
		offset = offset - (1LL << 21); // two's complement

	return offset * 4096LL;
}

#endif // __H_ARM64_INSN_COMMON
