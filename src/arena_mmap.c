#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>

#include <bpf/bpf.h>
#include "arena_compat.h"

int main(void)
{
    const int pages = 16;
    const long page_size = sysconf(_SC_PAGESIZE);

    if (page_size <= 0) {
        perror("sysconf");
        return 1;
    }

    const size_t arena_size = (size_t)pages * page_size;

    struct bpf_map_create_opts opts = {
        .sz = sizeof(opts),
        .map_flags = BPF_F_MMAPABLE,
    };

    printf("[INFO] Creating Arena map...\n");

    int fd = bpf_map_create(
        BPF_MAP_TYPE_ARENA_COMPAT,
        "arena_mmap",
        0,
        0,
        pages,
        &opts
    );

    if (fd < 0) {
        fprintf(stderr,
                "[FAIL] Map creation: %s\n",
                strerror(errno));
        return 1;
    }

    printf("[PASS] Arena created\n");
    printf("[INFO] Page size: %ld bytes\n", page_size);
    printf("[INFO] Mapping size: %zu bytes\n", arena_size);

    void *addr = mmap(
        NULL,
        arena_size,
        PROT_READ | PROT_WRITE,
        MAP_SHARED,
        fd,
        0
    );

    if (addr == MAP_FAILED) {
        fprintf(stderr,
                "[FAIL] mmap: %s\n",
                strerror(errno));
        close(fd);
        return 1;
    }

    printf("[PASS] mmap successful\n");
    printf("[INFO] Mapped address: %p\n", addr);

    /*
     * Do not access mapped memory yet.
     * Arena pages may not be allocated.
     */

    if (munmap(addr, arena_size) < 0) {
        perror("[FAIL] munmap");
        close(fd);
        return 1;
    }

    printf("[PASS] munmap successful\n");

    if (close(fd) < 0) {
        perror("[FAIL] close");
        return 1;
    }

    printf("[PASS] Arena descriptor closed\n");

    return 0;
}
