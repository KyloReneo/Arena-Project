// SPDX-License-Identifier: GPL-2.0

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>

#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#define ARENA_PAGES 16
#define TEST_VALUE 0x12345678

struct shared_results {
    uint64_t page_address;
    uint32_t allocation_success;
    uint32_t written_value;
    uint32_t observed_value;
    uint32_t verification_success;
};


int main(void)
{
    struct bpf_object *obj = NULL;
    struct bpf_map *arena_map = NULL;
    struct bpf_map *bss_map = NULL;
    struct bpf_program *prog = NULL;

    void *reserved = MAP_FAILED;
    void *mapping = MAP_FAILED;

    struct shared_results results = {0};

    LIBBPF_OPTS(bpf_test_run_opts, opts);

    int err = 1;
    int arena_fd;
    int bss_fd;
    int prog_fd;
    uint32_t key = 0;

    long page_size = sysconf(_SC_PAGESIZE);

    if (page_size <= 0) {
        perror("sysconf");
        return 1;
    }

    size_t arena_size =
        (size_t)ARENA_PAGES * (size_t)page_size;

    printf("[INFO] Opening BPF object...\n");

    obj = bpf_object__open_file(
        "tests/arena_shared.bpf.o",
        NULL
    );

    if (libbpf_get_error(obj)) {
        fprintf(stderr, "[FAIL] Opening BPF object\n");
        obj = NULL;
        goto cleanup;
    }

    arena_map = bpf_object__find_map_by_name(
        obj, "arena"
    );

    if (!arena_map) {
        fprintf(stderr, "[FAIL] Arena map not found\n");
        goto cleanup;
    }

    /*
     * Reserve a virtual address range.
     */
    reserved = mmap(
        NULL,
        arena_size,
        PROT_NONE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0
    );

    if (reserved == MAP_FAILED) {
        perror("[FAIL] Reservation");
        goto cleanup;
    }

    uint64_t start = (uint64_t)(uintptr_t)reserved;
    uint64_t end = start + arena_size - 1;

    if ((start >> 32) != (end >> 32)) {
        fprintf(stderr,
                "[FAIL] Range crosses 4GB boundary\n");
        goto cleanup;
    }

    int ret = bpf_map__set_map_extra(
        arena_map,
        start
    );

    if (ret) {
        fprintf(stderr,
                "[FAIL] map_extra: %s\n",
                strerror(-ret));
        goto cleanup;
    }

    printf("[INFO] Arena base: %p\n", reserved);

    /*
     * Load maps and BPF programs.
     */
    ret = bpf_object__load(obj);

    if (ret) {
        fprintf(stderr,
                "[FAIL] BPF load: %s\n",
                strerror(-ret));
        goto cleanup;
    }

    printf("[PASS] BPF object loaded\n");

    arena_fd = bpf_map__fd(arena_map);

    if (arena_fd < 0) {
        fprintf(stderr, "[FAIL] Arena FD\n");
        goto cleanup;
    }

    /*
     * Replace only our own reserved mapping.
     */
    mapping = mmap(
        reserved,
        arena_size,
        PROT_READ | PROT_WRITE,
        MAP_SHARED | MAP_FIXED,
        arena_fd,
        0
    );

    if (mapping == MAP_FAILED) {
        perror("[FAIL] Arena mmap");
        goto cleanup;
    }

    reserved = MAP_FAILED;

    if (mapping != (void *)(uintptr_t)start) {
        fprintf(stderr, "[FAIL] Mapping address mismatch\n");
        goto cleanup;
    }

    printf("[PASS] Arena mmap successful\n");

    prog = bpf_object__find_program_by_name(
        obj,
        "arena_shared_allocate"
    );

    if (!prog) {
        fprintf(stderr, "[FAIL] BPF program not found\n");
        goto cleanup;
    }

    prog_fd = bpf_program__fd(prog);

    printf("[INFO] Running allocation program...\n");

    ret = bpf_prog_test_run_opts(
        prog_fd,
        &opts
    );

    if (ret) {
        perror("[FAIL] BPF execution");
        goto cleanup;
    }

    if (opts.retval != 0) {
        fprintf(stderr,
                "[FAIL] BPF returned %u\n",
                opts.retval);
        goto cleanup;
    }

    bss_map = bpf_object__find_map_by_name(
        obj, ".bss"
    );

    if (!bss_map) {
        fprintf(stderr, "[FAIL] BSS map not found\n");
        goto cleanup;
    }

    bss_fd = bpf_map__fd(bss_map);

    if (bpf_map_lookup_elem(
            bss_fd,
            &key,
            &results) != 0) {
        perror("[FAIL] Reading BSS");
        goto cleanup;
    }

    printf("[INFO] Allocation success: %u\n",
           results.allocation_success);

    printf("[INFO] BPF written value: 0x%08x\n",
           results.written_value);

    printf("[INFO] BPF page address: 0x%llx\n",
           (unsigned long long)results.page_address);

    if (!results.allocation_success) {
        fprintf(stderr, "[FAIL] Allocation failed\n");
        goto cleanup;
    }

    /*
     * Arena pointers are represented using their
     * lower 32 bits on the BPF side.
     */
    uint32_t offset = (uint32_t)(
        (uint32_t)results.page_address -
        (uint32_t)start
    );

    if (offset % (uint32_t)page_size != 0 ||
        offset > arena_size - sizeof(uint32_t)) {
        fprintf(stderr,
                "[FAIL] Invalid Arena page offset: %u\n",
                offset);
        goto cleanup;
    }

    volatile uint32_t *shared_value =
        (volatile uint32_t *)(
            (char *)mapping + offset
        );

    printf("[INFO] Reading shared memory...\n");

    uint32_t observed = *shared_value;

    printf("[INFO] Userspace observed: 0x%08x\n",
           observed);

    if (observed != TEST_VALUE) {
        fprintf(stderr,
                "[FAIL] Shared memory mismatch\n");
        goto cleanup;
    }

    printf("[PASS] BPF -> Userspace sharing works\n");
    /*
 * Userspace writes a new value.
 */
*shared_value = 0x87654321;

printf("[INFO] Userspace wrote: 0x%08x\n",
       *shared_value);

/*
 * Run the second BPF program.
 */
struct bpf_program *verify_prog =
    bpf_object__find_program_by_name(
        obj,
        "arena_shared_verify"
    );

if (!verify_prog) {
    fprintf(stderr, "[FAIL] Verify program not found\n");
    goto cleanup;
}

LIBBPF_OPTS(bpf_test_run_opts, verify_opts);

ret = bpf_prog_test_run_opts(
    bpf_program__fd(verify_prog),
    &verify_opts
);

if (ret || verify_opts.retval != 0) {
    fprintf(stderr,
            "[FAIL] BPF verification execution\n");
    goto cleanup;
}

/*
 * Read updated BPF results.
 */
if (bpf_map_lookup_elem(
        bss_fd,
        &key,
        &results) != 0) {
    perror("[FAIL] Reading verification results");
    goto cleanup;
}

printf("[INFO] BPF observed: 0x%08x\n",
       results.observed_value);

if (results.observed_value != 0x87654321 ||
    results.verification_success != 1) {

    fprintf(stderr,
            "[FAIL] Userspace -> BPF mismatch\n");
    goto cleanup;
}

printf("[PASS] Bidirectional shared memory works\n");
    err = 0;

cleanup:
    if (mapping != MAP_FAILED)
        munmap(mapping, arena_size);

    if (reserved != MAP_FAILED)
        munmap(reserved, arena_size);

    bpf_object__close(obj);

    return err;
}
