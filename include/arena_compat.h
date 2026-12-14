#ifndef ARENA_COMPAT_H
#define ARENA_COMPAT_H

#include <linux/bpf.h>

/*
 * Compatibility definition for Ubuntu 24.04 UAPI headers.
 *
 * Verified against the installed Linux 7.0.0-44-generic
 * kernel UAPI, where ARENA immediately follows CGRP_STORAGE.
 *
 * This header is intended for the project's current
 * userspace build environment.
 */

#define BPF_MAP_TYPE_ARENA_COMPAT \
    (BPF_MAP_TYPE_CGRP_STORAGE + 1)

#endif
