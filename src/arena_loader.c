// SPDX-License-Identifier: GPL-2.0

#include <sys/mman.h>
#include <stdint.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <string.h>
#include <stdarg.h>

#include <bpf/libbpf.h>
#include <bpf/bpf.h>

struct arena_results {
    int allocation_success;
    int free_completed;
};

static int libbpf_logger(enum libbpf_print_level level,
                         const char *format,
                         va_list args)
{
    if (level == LIBBPF_DEBUG)
        return 0;

    return vfprintf(stderr, format, args);
}

int main(void)
{
    struct bpf_map *arena_map;
    void *reserved_addr = MAP_FAILED;
    size_t arena_size = 16 * 4096;
    struct bpf_object *obj = NULL;
    struct bpf_program *prog;
    struct bpf_map *results_map;

    struct arena_results results = {0};

    LIBBPF_OPTS(bpf_test_run_opts, test_opts);

    int err;
    int prog_fd;
    int map_fd;
    __u32 key = 0;

    libbpf_set_print(libbpf_logger);

    printf("[INFO] Opening BPF object...\n");

    obj = bpf_object__open_file(
        "tests/arena_alloc.bpf.o",
        NULL
    );

    if (!obj) {
        fprintf(stderr, "[FAIL] Cannot open BPF object\n");
        return 1;
    }

    err = libbpf_get_error(obj);

    if (err) {
        fprintf(stderr,
                "[FAIL] Opening object: %s\n",
                strerror(-err));
        obj = NULL;
        goto cleanup;
    }

    printf("[PASS] BPF object opened\n");

    printf("[INFO] Loading BPF object into kernel...\n");

    /*
    * Reserve a userspace virtual address for Arena.
    * No physical pages are allocated by this reservation.
    */
    reserved_addr = mmap(
        NULL,
        arena_size,
        PROT_NONE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0
    );

    if (reserved_addr == MAP_FAILED) {
        perror("[FAIL] Address reservation");
        err = 1;
        goto cleanup;
    }

    /*
    * Arena must not cross a 4GB address boundary.
    */
    uint64_t start = (uint64_t)(uintptr_t)reserved_addr;
    uint64_t end = start + arena_size - 1;

    if ((start >> 32) != (end >> 32)) {
        fprintf(stderr,
                "[FAIL] Reserved range crosses 4GB boundary\n");
        err = 1;
        goto cleanup;
    }

    arena_map = bpf_object__find_map_by_name(obj, "arena");

    if (!arena_map) {
        fprintf(stderr, "[FAIL] Arena map not found\n");
        err = 1;
        goto cleanup;
    }

    err = bpf_map__set_map_extra(arena_map, start);

    if (err) {
        fprintf(stderr,
                "[FAIL] Setting map_extra: %s\n",
                strerror(-err));
        goto cleanup;
    }

    printf("[INFO] Arena user address: %p\n", reserved_addr);
    printf("[PASS] Arena map_extra configured\n");
    err = bpf_object__load(obj);

    if (err) {
        fprintf(stderr,
                "[FAIL] BPF load: %s (%d)\n",
                strerror(-err), err);
        goto cleanup;
    }

    printf("[PASS] BPF object loaded\n");

    prog = bpf_object__find_program_by_name(
        obj, "arena_alloc_test"
    );

    if (!prog) {
        fprintf(stderr, "[FAIL] Program not found\n");
        goto cleanup;
    }

    prog_fd = bpf_program__fd(prog);

    if (prog_fd < 0) {
        fprintf(stderr, "[FAIL] Invalid program FD\n");
        goto cleanup;
    }

    printf("[INFO] Program FD: %d\n", prog_fd);

    printf("[INFO] Executing BPF program...\n");

    err = bpf_prog_test_run_opts(
        prog_fd,
        &test_opts
    );

    if (err) {
        fprintf(stderr,
                "[FAIL] Program execution: %s\n",
                strerror(errno));
        goto cleanup;
    }

    printf("[PASS] BPF program executed\n");
    printf("[INFO] BPF return value: %u\n",
           test_opts.retval);

    results_map = bpf_object__find_map_by_name(
        obj, ".bss"
    );

    if (!results_map) {
        fprintf(stderr,
                "[FAIL] Results map not found\n");
        goto cleanup;
    }

    map_fd = bpf_map__fd(results_map);

    if (map_fd < 0) {
        fprintf(stderr,
                "[FAIL] Invalid results map FD\n");
        goto cleanup;
    }

    err = bpf_map_lookup_elem(
        map_fd,
        &key,
        &results
    );

    if (err) {
        fprintf(stderr,
                "[FAIL] Reading results: %s\n",
                strerror(errno));
        goto cleanup;
    }

    printf("\n========== ARENA RESULTS ==========\n");

    printf("Allocation success: %d\n",
           results.allocation_success);

    printf("Free completed: %d\n",
           results.free_completed);

    if (test_opts.retval == 0 &&
        results.allocation_success == 1 &&
        results.free_completed == 1) {

        printf("[PASS] Arena allocation/free test\n");
        err = 0;

    } else {
        printf("[FAIL] Arena allocation/free test\n");
        err = 1;
    }

cleanup:
    bpf_object__close(obj);

    if (reserved_addr != MAP_FAILED)
        munmap(reserved_addr, arena_size);

    return err ? 1 : 0;
}
