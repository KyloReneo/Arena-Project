/*
 * arena_smoke.c - Verify creation of a BPF_MAP_TYPE_ARENA map.
 *
 * This standalone smoke test requires libbpf headers that define
 * BPF_MAP_TYPE_ARENA and a kernel that supports arena maps. It creates an
 * mmapable arena map, prints its file descriptor, and closes it.
 */

#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include "arena_compat.h"

#include <bpf/bpf.h>
#include <linux/bpf.h>

int main(void)
{
    /* Set the options size for libbpf forward/backward compatibility. */
    struct bpf_map_create_opts opts = {
        .sz = sizeof(struct bpf_map_create_opts),

        /* Arena maps are mmapable, so request the required map flag. */
        .map_flags = BPF_F_MMAPABLE,
    };

    printf("[INFO] Creating eBPF Arena map...\n");

    int fd = bpf_map_create(
        BPF_MAP_TYPE_ARENA_COMPAT,
        "arena_smoke",
        0,
        0,
        16,
        &opts
    );

    if (fd < 0) {
        fprintf(stderr,
                "[FAIL] Arena creation failed: %s\n",
                strerror(errno));
        return 1;
    }

    printf("[PASS] Arena map created successfully\n");
    printf("[INFO] Map FD: %d\n", fd);

    /* Close our map descriptor; the map is destroyed when
    * no remaining references keep it alive.
    */
    if (close(fd) < 0) {
        fprintf(stderr,
                "[FAIL] Arena map close failed: %s\n",
                strerror(errno));
        return 1;
    }

    printf("[PASS] Arena map closed successfully\n");

    return 0;
}
