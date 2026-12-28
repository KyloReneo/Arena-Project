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
#include <time.h>

#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#define ARENA_PAGES 16
#define VALUE_GEN1 0x11111111U
#define VALUE_GEN2 0x22222222U
#define USER_VALUE 0x87654321U

struct lifecycle_results {
    uint64_t page_address;
    uint64_t first_address;
    uint64_t second_address;

    uint32_t generation;
    uint32_t observed_value;
    uint32_t operation_status;
    uint32_t free_count;
};

static int run_program(
    struct bpf_object *obj,
    const char *name)
{
    struct bpf_program *prog =
        bpf_object__find_program_by_name(obj, name);

    if (!prog) {
        fprintf(stderr, "[FAIL] Program missing: %s\n", name);
        return -1;
    }

    LIBBPF_OPTS(bpf_test_run_opts, opts);

    int ret = bpf_prog_test_run_opts(
        bpf_program__fd(prog),
        &opts
    );

    if (ret) {
        fprintf(stderr,
                "[FAIL] %s execution: %s\n",
                name, strerror(errno));
        return -1;
    }

    if (opts.retval != 0) {
        fprintf(stderr,
                "[FAIL] %s returned %u\n",
                name, opts.retval);
        return -1;
    }

    return 0;
}

static int read_results(
    int bss_fd,
    struct lifecycle_results *results)
{
    uint32_t key = 0;

    return bpf_map_lookup_elem(
        bss_fd, &key, results
    );
}

static volatile uint32_t *resolve_page(
    void *mapping,
    uint64_t base,
    uint64_t address,
    size_t arena_size,
    size_t page_size)
{
    uint32_t offset = (uint32_t)(
        (uint32_t)address - (uint32_t)base
    );

    if (offset % page_size != 0 ||
        offset > arena_size - sizeof(uint32_t))
        return NULL;

    return (volatile uint32_t *)(
        (char *)mapping + offset
    );
}

static double elapsed_ms(
    struct timespec start,
    struct timespec end)
{
    return
        (end.tv_sec - start.tv_sec) * 1000.0 +
        (end.tv_nsec - start.tv_nsec) / 1000000.0;
}

static int run_cycle(
    int cycle,
    FILE *csv)
{
    struct bpf_object *obj = NULL;
    struct bpf_map *arena_map;
    struct bpf_map *bss_map;

    struct lifecycle_results results = {0};

    void *reserved = MAP_FAILED;
    void *mapping = MAP_FAILED;

    int status = 1;
    int arena_fd;
    int bss_fd;

    uint64_t first = 0;
    uint64_t second = 0;

    struct timespec begin, end;

    long ps = sysconf(_SC_PAGESIZE);

    if (ps <= 0)
        return 1;

    size_t page_size = (size_t)ps;
    size_t arena_size = ARENA_PAGES * page_size;

    clock_gettime(CLOCK_MONOTONIC, &begin);

    obj = bpf_object__open_file(
        "tests/arena_lifecycle.bpf.o",
        NULL
    );

    if (libbpf_get_error(obj)) {
        obj = NULL;
        goto cleanup;
    }

    arena_map = bpf_object__find_map_by_name(
        obj, "arena"
    );

    if (!arena_map)
        goto cleanup;

    reserved = mmap(
        NULL,
        arena_size,
        PROT_NONE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0
    );

    if (reserved == MAP_FAILED)
        goto cleanup;

    uint64_t base = (uint64_t)(uintptr_t)reserved;

    if ((base >> 32) !=
        ((base + arena_size - 1) >> 32))
        goto cleanup;

    if (bpf_map__set_map_extra(arena_map, base))
        goto cleanup;

    if (bpf_object__load(obj))
        goto cleanup;

    arena_fd = bpf_map__fd(arena_map);

    mapping = mmap(
        reserved,
        arena_size,
        PROT_READ | PROT_WRITE,
        MAP_SHARED | MAP_FIXED,
        arena_fd,
        0
    );

    if (mapping == MAP_FAILED)
        goto cleanup;

    reserved = MAP_FAILED;

    bss_map = bpf_object__find_map_by_name(
        obj, ".bss"
    );

    if (!bss_map)
        goto cleanup;

    bss_fd = bpf_map__fd(bss_map);

    /*
     * Generation 1
     */
    if (run_program(
            obj, "lifecycle_allocate_first"))
        goto cleanup;

    if (read_results(bss_fd, &results))
        goto cleanup;

    first = results.first_address;

    if (!first || results.generation != 1)
        goto cleanup;

    volatile uint32_t *page =
        resolve_page(
            mapping,
            base,
            first,
            arena_size,
            page_size
        );

    if (!page)
        goto cleanup;

    if (*page != VALUE_GEN1)
        goto cleanup;

    /*
     * Userspace modifies generation 1.
     */
    *page = USER_VALUE;

    if (run_program(
            obj, "lifecycle_verify_user"))
        goto cleanup;

    if (read_results(bss_fd, &results))
        goto cleanup;

    if (results.observed_value != USER_VALUE)
        goto cleanup;

    /*
     * Free generation 1.
     */
    if (run_program(obj, "lifecycle_free"))
        goto cleanup;

    if (read_results(bss_fd, &results))
        goto cleanup;

    if (results.page_address != 0 ||
        results.free_count != 1)
        goto cleanup;

    /*
     * IMPORTANT:
     * Do not dereference the old page pointer.
     */
    page = NULL;

    /*
     * Generation 2
     */
    if (run_program(
            obj, "lifecycle_allocate_second"))
        goto cleanup;

    if (read_results(bss_fd, &results))
        goto cleanup;

    second = results.second_address;

    if (!second || results.generation != 2)
        goto cleanup;

    page = resolve_page(
        mapping,
        base,
        second,
        arena_size,
        page_size
    );

    if (!page)
        goto cleanup;

    if (*page != VALUE_GEN2)
        goto cleanup;

    /*
     * Free generation 2.
     */
    if (run_program(obj, "lifecycle_free"))
        goto cleanup;

    if (read_results(bss_fd, &results))
        goto cleanup;

    if (results.page_address != 0 ||
        results.free_count != 2)
        goto cleanup;

    status = 0;

cleanup:
    clock_gettime(CLOCK_MONOTONIC, &end);

    if (mapping != MAP_FAILED)
        munmap(mapping, arena_size);

    if (reserved != MAP_FAILED)
        munmap(reserved, arena_size);

    bpf_object__close(obj);

    double duration = elapsed_ms(begin, end);

    fprintf(
        csv,
        "%d,%d,0x%llx,0x%llx,%d,%.3f\n",
        cycle,
        status == 0,
        (unsigned long long)first,
        (unsigned long long)second,
        first != 0 && first == second,
        duration
    );

    fflush(csv);

    printf(
        "[%d] %s | first=0x%llx second=0x%llx "
        "| reused=%d | %.3f ms\n",
        cycle,
        status == 0 ? "PASS" : "FAIL",
        (unsigned long long)first,
        (unsigned long long)second,
        first != 0 && first == second,
        duration
    );

    return status;
}

int main(int argc, char **argv)
{
    int cycles = 10;

    if (argc > 1) {
        char *end = NULL;
        long parsed = strtol(argv[1], &end, 10);

        if (!end || *end != '\0' ||
            parsed < 1 || parsed > 1000) {
            fprintf(stderr,
                    "Usage: %s [cycles: 1..1000]\n",
                    argv[0]);
            return 1;
        }

        cycles = (int)parsed;
    }

    FILE *csv = fopen(
        "results/lifecycle.csv",
        "w"
    );

    if (!csv) {
        perror("fopen");
        return 1;
    }

    fprintf(
        csv,
        "cycle,passed,first_address,second_address,"
        "same_address,duration_ms\n"
    );

    int failures = 0;

    for (int i = 1; i <= cycles; i++) {
        if (run_cycle(i, csv))
            failures++;
    }

    fclose(csv);

    printf("\n========== SUMMARY ==========\n");
    printf("Cycles: %d\n", cycles);
    printf("Passed: %d\n", cycles - failures);
    printf("Failed: %d\n", failures);
    printf("Results: results/lifecycle.csv\n");

    return failures ? 1 : 0;
}
