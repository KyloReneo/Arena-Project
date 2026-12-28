// SPDX-License-Identifier: GPL-2.0

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#ifndef __BPF_FEATURE_ADDR_SPACE_CAST
#error "LLVM 19+ with Arena support is required"
#endif

#define __arena __attribute__((address_space(1)))

#define VALUE_GEN1 0x11111111
#define VALUE_GEN2 0x22222222
#define USER_VALUE 0x87654321

struct {
    __uint(type, BPF_MAP_TYPE_ARENA);
    __uint(max_entries, 16);
    __uint(map_flags, BPF_F_MMAPABLE);
} arena SEC(".maps");

extern void __arena *bpf_arena_alloc_pages(
    void *map,
    void __arena *addr,
    __u32 page_cnt,
    int node_id,
    __u64 flags
) __ksym;

extern void bpf_arena_free_pages(
    void *map,
    void __arena *ptr,
    __u32 page_cnt
) __ksym;

/*
 * Results and control state.
 *
 * Layout must match userspace lifecycle_results.
 */
volatile __u64 page_address = 0;
volatile __u64 first_address = 0;
volatile __u64 second_address = 0;

volatile __u32 generation = 0;
volatile __u32 observed_value = 0;
volatile __u32 operation_status = 0;
volatile __u32 free_count = 0;

/*
 * Status:
 * 0 = success
 * 1 = allocation failure
 * 2 = no active page
 * 3 = verification mismatch
 * 4 = temporary association allocation failed
 */

static __always_inline int associate_arena(void)
{
    /*
     * Ensure this program has an explicit Arena reference.
     *
     * This is a compatibility approach for programs that
     * reconstruct a pointer stored in BSS.
     */
    void __arena *tmp = bpf_arena_alloc_pages(
        &arena, NULL, 1, -1, 0
    );

    if (!tmp)
        return -1;

    bpf_arena_free_pages(&arena, tmp, 1);
    return 0;
}

/*
 * Allocate first generation.
 */
SEC("syscall")
int lifecycle_allocate_first(void *ctx)
{
    __u32 __arena *page;

    operation_status = 0;
    page_address = 0;
    first_address = 0;
    second_address = 0;
    generation = 0;
    free_count = 0;

    page = bpf_arena_alloc_pages(
        &arena, NULL, 1, -1, 0
    );

    if (!page) {
        operation_status = 1;
        return 1;
    }

    *page = VALUE_GEN1;

    page_address = (__u64)(unsigned long)page;
    first_address = page_address;

    generation = 1;
    return 0;
}

/*
 * Verify the userspace write.
 */
SEC("syscall")
int lifecycle_verify_user(void *ctx)
{
    __u32 __arena *page;

    operation_status = 0;
    observed_value = 0;

    if (associate_arena()) {
        operation_status = 4;
        return 4;
    }

    if (!page_address) {
        operation_status = 2;
        return 2;
    }

    page = (__u32 __arena *)(unsigned long)page_address;

    observed_value = *page;

    if (observed_value != USER_VALUE) {
        operation_status = 3;
        return 3;
    }

    return 0;
}

/*
 * Explicitly free the current page.
 */
SEC("syscall")
int lifecycle_free(void *ctx)
{
    __u32 __arena *page;

    operation_status = 0;

    if (associate_arena()) {
        operation_status = 4;
        return 4;
    }

    if (!page_address) {
        operation_status = 2;
        return 2;
    }

    page = (__u32 __arena *)(unsigned long)page_address;

    bpf_arena_free_pages(&arena, page, 1);

    /*
     * Invalidate the saved pointer immediately.
     */
    page_address = 0;
    free_count++;

    return 0;
}

/*
 * Allocate second generation.
 */
SEC("syscall")
int lifecycle_allocate_second(void *ctx)
{
    __u32 __arena *page;

    operation_status = 0;

    if (page_address) {
        operation_status = 2;
        return 2;
    }

    page = bpf_arena_alloc_pages(
        &arena, NULL, 1, -1, 0
    );

    if (!page) {
        operation_status = 1;
        return 1;
    }

    *page = VALUE_GEN2;

    page_address = (__u64)(unsigned long)page;
    second_address = page_address;

    generation = 2;
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
