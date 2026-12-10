/* SPDX-License-Identifier: MIT */
#ifndef BR2_OFFLOAD_H
#define BR2_OFFLOAD_H

#include "s3.h"

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

struct offload_opts {
    char root[4096];          /* canonical scan root, no trailing slash */
    size_t root_len;
    char prefix[512];         /* object key prefix, "" or ending in '/' */
    long long min_age;        /* seconds since last modification */
    unsigned long long max_size;
    int retries;              /* attempts per file */
    bool dry_run;
    bool include_lowres;
    bool content_encoding;
};

struct offload_stats {
    atomic_ullong tiles_seen;
    atomic_ullong candidates;
    atomic_ullong uploaded;
    atomic_ullong bytes_uploaded;
    atomic_ullong deleted;
    atomic_ullong bytes_freed;
    atomic_ullong changed;     /* modified while being offloaded: kept locally */
    atomic_ullong failed;
    atomic_ullong recovered;   /* leftovers of an interrupted run restored */
};

extern struct offload_stats g_stats;
extern atomic_bool g_fatal;

/* Starts a new scan: resets the failure streak and derives the token that
 * marks temporary names created during this scan (see safe_delete()). */
void offload_begin_cycle(unsigned long cycle);

/* Builds "<prefix><relpath>" into `out`. Returns 0 or -1 if too long. */
int offload_object_key(const struct offload_opts *o, const char *relpath, char *out, size_t outsz);

/* Uploads one tile and, once R2 has acknowledged it, removes the local copy
 * unless it was modified in the meantime. `c` may be NULL in dry-run mode. */
void offload_file(const struct offload_opts *o, s3_client *c, const char *path);

/* If `path` is a temporary file left behind by an interrupted earlier run,
 * restores it (or discards it when a newer file took its place) and returns
 * true. Returns false for any other file. */
bool offload_recover_leftover(const struct offload_opts *o, const char *path);

#endif
