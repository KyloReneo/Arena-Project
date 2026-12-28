// SPDX-License-Identifier: GPL-2.0

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#ifndef __BPF_FEATURE_ADDR_SPACE_CAST
#warning "LLVM Arena address-space feature macro is not defined; compilation may require an address-space-capable LLVM"
#endif

#define __arena __attribute__((address_space(1)))

#define TEST_VALUE 0x12345678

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
 * Results visible to userspace through .bss.
 */
volatile __u64 page_address = 0;
volatile __u32 allocation_success = 0;
volatile __u32 written_value = 0;

SEC("syscall")
int arena_shared_allocate(void *ctx)
{
    __u32 __arena *page;

    allocation_success = 0;
    written_value = 0;
    page_address = 0;

    page = bpf_arena_alloc_pages(
        &arena,
        NULL,
        1,
        -1,
        0
    );

    if (!page)
        return 1;

    /*
     * Write directly into Arena memory.
     */
    *page = TEST_VALUE;

    /*
     * Save the user-space representation.
     */
    page_address = (__u64)(unsigned long)page;

    written_value = TEST_VALUE;
    allocation_success = 1;

    /*
     * Intentionally keep the page allocated.
     * Userspace must read it before cleanup.
     */
    return 0;
}
#define USER_VALUE 0x87654321

volatile __u32 observed_value = 0;
volatile __u32 verification_success = 0;

SEC("syscall")
int arena_shared_verify(void *ctx)
{
    __u32 __arena *page;
    void __arena *temporary_page;

    observed_value = 0;
    verification_success = 0;

    /*
     * Establish an explicit association between
     * this BPF program and the Arena map.
     */
    temporary_page = bpf_arena_alloc_pages(
        &arena,
        NULL,
        1,
        -1,
        0
    );

    if (!temporary_page)
        return 3;

    /*
     * Release the temporary page immediately.
     * The original shared page remains allocated.
     */
    bpf_arena_free_pages(
        &arena,
        temporary_page,
        1
    );

    if (!page_address)
        return 1;

    /*
     * Reconstruct the Arena pointer.
     */
    page = (__u32 __arena *)(unsigned long)page_address;

    observed_value = *page;

    if (observed_value != USER_VALUE)
        return 2;

    verification_success = 1;

    return 0;
}
char LICENSE[] SEC("license") = "GPL";
