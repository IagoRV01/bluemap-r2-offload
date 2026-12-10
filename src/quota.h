/* SPDX-License-Identifier: MIT */
#ifndef BR2_QUOTA_H
#define BR2_QUOTA_H

#include <stdbool.h>
#include <stddef.h>

/* ------------------------------------------------------------------------
 * Bucket size budget, shared by all upload threads.
 *
 * `used` is an upper bound of the bucket size: it starts from a listing of
 * the bucket and grows with every upload. Overwriting an existing object
 * counts its size twice until the next listing, which errs on the safe side.
 * ------------------------------------------------------------------------ */

/* limit == 0 disables the budget. */
void quota_init(unsigned long long limit, unsigned long long used);
bool quota_enabled(void);
unsigned long long quota_limit(void);
unsigned long long quota_used(void);

/* True once an upload did not fit: the scan should stop. */
bool quota_full(void);

/* Reserves `n` bytes before an upload. Returns false (and marks the budget
 * full) when they do not fit. */
bool quota_reserve(unsigned long long n);
/* The upload succeeded: the reserved bytes are now in the bucket. */
void quota_commit(unsigned long long n);
/* The upload did not happen: give the reservation back. */
void quota_release(unsigned long long n);
/* An upload failed in a way that leaves it unknown whether the object was
 * stored (e.g. the connection dropped after the body was sent). The saved
 * state is then left "dirty" so that the next run lists the bucket again. */
void quota_mark_uncertain(void);
bool quota_uncertain(void);

/* ------------------------------------------------------------------------
 * Persistent state: last known bucket size, so the bucket is not listed on
 * every run. A run marks the state "dirty" before uploading and "clean" when
 * it finishes; a dirty state (crash, kill -9) forces a new listing.
 * ------------------------------------------------------------------------ */

struct quota_state {
    char endpoint[512];
    char bucket[64];
    unsigned long long bytes;
    unsigned long long objects;
    long long synced;   /* unix time of the last listing */
    bool clean;
};

/* Picks the state directory: `cli` if given, else $STATE_DIRECTORY (set by
 * systemd's StateDirectory=), else $XDG_STATE_HOME/bluemap-r2-offload, else
 * ~/.local/state/bluemap-r2-offload. Creates it (mode 0700) if needed.
 * Returns 0, or -1 after logging the problem. */
int quota_state_dir(const char *cli, char *out, size_t outsz);

/* Takes an exclusive lock for `bucket` in `dir`, held until the process
 * exits. Returns the lock fd, -2 when another process holds it, -1 on error. */
int quota_lock(const char *dir, const char *bucket);

/* Returns 0 when loaded, 1 when there is no state yet, -1 on error (a
 * corrupt file is reported and treated as missing by the caller). */
int quota_state_load(const char *path, struct quota_state *st);

/* Writes the state atomically (temporary file, fsync, rename). Returns 0/-1. */
int quota_state_save(const char *path, const struct quota_state *st);

#endif
