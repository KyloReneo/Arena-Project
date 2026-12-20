// SPDX-License-Identifier: GPL-2.0

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#ifndef BPF_F_MMAPABLE
#define BPF_F_MMAPABLE (1U << 10)
#endif

/*
 * Arena map with capacity for 16 pages.
 */
struct {
    __uint(type, BPF_MAP_TYPE_ARENA);
    __uint(max_entries, 16);
    __uint(map_flags, BPF_F_MMAPABLE);
} arena SEC(".maps");

/*
 * Arena allocation/free kfunc declarations.
 *
 * Clang 18 does not support automatic arena address-space
 * conversion. This initial test does not dereference or
 * convert the returned pointer.
 */
extern void *bpf_arena_alloc_pages(
    void *map,
    void *addr,
    __u32 page_cnt,
    int node_id,
    __u64 flags
) __ksym;

extern void bpf_arena_free_pages(
    void *map,
    void *ptr,
    __u32 page_cnt
) __ksym;

/*
 * Observable test results.
 */
volatile int allocation_success = 0;
volatile int free_completed = 0;

SEC("syscall")
int arena_alloc_test(void *ctx)
{
    void *page;

    allocation_success = 0;
    free_completed = 0;

    page = bpf_arena_alloc_pages(
        &arena,
        NULL,
        1,
        -1,
        0
    );

    if (!page)
        return 1;

    allocation_success = 1;

    bpf_arena_free_pages(
        &arena,
        page,
        1
    );

    free_completed = 1;

    return 0;
}

char LICENSE[] SEC("license") = "GPL";
