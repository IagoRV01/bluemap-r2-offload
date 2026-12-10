/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "offload.h"
#include "quota.h"
#include "tile.h"
#include "util.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1 << 0)
#endif

/* Temporary names look like "<tile>.r2offload-<token>-<seq>.tmp", where the
 * token is unique to one scan of one process (pid, process start time and
 * scan number: pids alone repeat after a reboot) and seq is unique per file. */
#define TMP_TAG ".r2offload-"
#define TMP_EXT ".tmp"

/* After this many uploads in a row fail, the scan is abandoned: the endpoint
 * is most likely unreachable, and each file would otherwise spend its whole
 * retry budget before the next one is tried. */
#define MAX_CONSECUTIVE_FAILURES 10

struct offload_stats g_stats;
atomic_bool g_fatal;
static char g_token[64];
static atomic_ulong g_tmp_seq;
static atomic_uint g_fail_streak;

void offload_begin_cycle(unsigned long cycle)
{
    static long long started;
    if (started == 0)
        started = (long long)time(NULL);
    snprintf(g_token, sizeof g_token, "%ld-%llx-%lu", (long)getpid(), started, cycle);
    atomic_store(&g_fail_streak, 0);
}

static void note_upload_failure(void)
{
    if (atomic_fetch_add(&g_fail_streak, 1) + 1 == MAX_CONSECUTIVE_FAILURES) {
        log_error("%d uploads failed in a row; abandoning this scan", MAX_CONSECUTIVE_FAILURES);
        request_cycle_abort();
    }
}

int offload_object_key(const struct offload_opts *o, const char *relpath, char *out, size_t outsz)
{
    int n = snprintf(out, outsz, "%s%s", o->prefix, relpath);
    if (n <= 0 || (size_t)n >= outsz || n > 1024)
        return -1;
    return 0;
}

/* Same inode, same content generation. ctime is deliberately not compared:
 * our own rename() updates it. */
static bool same_version(const struct stat *a, const struct stat *b)
{
    return S_ISREG(a->st_mode) && S_ISREG(b->st_mode) && a->st_dev == b->st_dev &&
           a->st_ino == b->st_ino && a->st_size == b->st_size &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec && a->st_mtim.tv_nsec == b->st_mtim.tv_nsec;
}

/* renameat2(RENAME_NOREPLACE). Returns 0, -1 with errno, or 1 when the
 * kernel or file system does not support the flag. */
static int renameat2_noreplace(const char *from, const char *to)
{
#ifdef SYS_renameat2
    if (syscall(SYS_renameat2, AT_FDCWD, from, AT_FDCWD, to, RENAME_NOREPLACE) == 0)
        return 0;
    if (errno != ENOSYS && errno != EINVAL)
        return -1;
#else
    (void)from;
    (void)to;
#endif
    return 1;
}

/* Moves the tile out of the way under a name only this run uses. */
static int move_aside(const char *path, const char *tmp)
{
    int r = renameat2_noreplace(path, tmp);
    if (r <= 0)
        return r;
    /* Fallback: nobody else creates our temporary name, so check-then-rename
     * is safe here. (link()+unlink() would not be: it could delete a file
     * BlueMap renamed onto `path` in between.) */
    struct stat st;
    if (lstat(tmp, &st) == 0) {
        errno = EEXIST;
        return -1;
    }
    if (errno != ENOENT)
        return -1;
    return rename(path, tmp);
}

/* Puts the tile back, but never over a newer file BlueMap wrote meanwhile:
 * fails with EEXIST in that case. */
static int move_back(const char *tmp, const char *path)
{
    int r = renameat2_noreplace(tmp, path);
    if (r <= 0)
        return r;
    /* link() never replaces an existing name, so it is an atomic fallback. */
    if (link(tmp, path) == 0) {
        if (unlink(tmp) != 0)
            log_warn("could not remove temporary hard link: %s", strerror(errno));
        return 0;
    }
    if (errno == EEXIST)
        return -1;
    /* No hard links on this file system: last resort, small race window. */
    struct stat st;
    if (lstat(path, &st) == 0) {
        errno = EEXIST;
        return -1;
    }
    if (errno != ENOENT)
        return -1;
    return rename(tmp, path);
}

static int make_tmp_name(const char *path, char *out, size_t outsz)
{
    const char *slash = strrchr(path, '/');
    const char *base = slash ? slash + 1 : path;
    int n = snprintf(out, outsz, "%s" TMP_TAG "%s-%lu" TMP_EXT, path, g_token,
                     atomic_fetch_add(&g_tmp_seq, 1));
    if (n < 0 || (size_t)n >= outsz)
        return -1;
    if ((size_t)n - (size_t)(base - path) > NAME_MAX)
        return -1;
    return 0;
}

static ssize_t read_full(int fd, unsigned char *buf, size_t n)
{
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, buf + got, n - got);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (r == 0)
            break;
        got += (size_t)r;
    }
    return (ssize_t)got;
}

/* After a confirmed upload: delete the local tile if, and only if, it is
 * still exactly the version that was uploaded. The file is first renamed to
 * a private name so that BlueMap cannot replace it between the final check
 * and the unlink(). */
static void safe_delete(const char *path, const char *rel, const struct stat *uploaded)
{
    char tmp[PATH_MAX];
    if (make_tmp_name(path, tmp, sizeof tmp) != 0) {
        log_error("%s: uploaded, but the path is too long to delete safely; kept locally", rel);
        atomic_fetch_add(&g_stats.failed, 1);
        return;
    }

    if (move_aside(path, tmp) != 0) {
        if (errno == ENOENT)
            log_info("%s: uploaded, but it was removed locally in the meantime", rel);
        else {
            log_error("%s: uploaded, but the local copy could not be removed: %s", rel, strerror(errno));
            atomic_fetch_add(&g_stats.failed, 1);
        }
        return;
    }

    struct stat now;
    if (lstat(tmp, &now) == 0 && same_version(&now, uploaded)) {
        if (unlink(tmp) == 0) {
            atomic_fetch_add(&g_stats.deleted, 1);
            atomic_fetch_add(&g_stats.bytes_freed, (unsigned long long)uploaded->st_size);
            log_debug("%s: offloaded", rel);
            return;
        }
        log_error("%s: uploaded, but unlink failed: %s", rel, strerror(errno));
        atomic_fetch_add(&g_stats.failed, 1);
    } else {
        log_info("%s: modified during upload; keeping the newer local version", rel);
        atomic_fetch_add(&g_stats.changed, 1);
    }

    /* Put the file back where BlueMap and the web server expect it. */
    if (move_back(tmp, path) == 0)
        return;
    if (errno == EEXIST) {
        /* BlueMap already wrote an even newer tile there: ours is stale. */
        if (unlink(tmp) != 0)
            log_error("%s: could not remove stale temporary file: %s", rel, strerror(errno));
        return;
    }
    log_error("%s: could not restore the local file (%s); it will be recovered on the next run",
              rel, strerror(errno));
}

void offload_file(const struct offload_opts *o, s3_client *c, const char *path)
{
    const char *rel = path + o->root_len + 1;
    if (quota_full())
        return; /* bucket size limit reached: the tile stays local */
    char key[1100];
    if (offload_object_key(o, rel, key, sizeof key) != 0) {
        log_error("%s: object key would exceed 1024 bytes; skipped", rel);
        atomic_fetch_add(&g_stats.failed, 1);
        return;
    }

    /* O_NOFOLLOW: never follow a symlink swapped in after the scan.
     * O_NONBLOCK: never hang on a FIFO; harmless for regular files. */
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY);
    if (fd < 0) {
        if (errno == ENOENT)
            log_debug("%s: vanished before upload", rel);
        else if (errno == ELOOP)
            log_debug("%s: is now a symlink; skipped", rel);
        else {
            log_error("%s: open: %s", rel, strerror(errno));
            atomic_fetch_add(&g_stats.failed, 1);
        }
        return;
    }

    unsigned char *buf = NULL;
    struct stat st, st2;
    if (fstat(fd, &st) != 0) {
        log_error("%s: fstat: %s", rel, strerror(errno));
        atomic_fetch_add(&g_stats.failed, 1);
        goto out_close;
    }
    if (!S_ISREG(st.st_mode))
        goto out_close;

    /* Re-check the age with a fresh clock: the queue may have been long. */
    long long age = (long long)time(NULL) - (long long)st.st_mtime;
    if (age < o->min_age) {
        log_debug("%s: modified %llds ago, not old enough", rel, age);
        goto out_close;
    }
    if ((unsigned long long)st.st_size > o->max_size) {
        log_warn("%s: %lld bytes exceeds --max-size; skipped", rel, (long long)st.st_size);
        goto out_close;
    }
    atomic_fetch_add(&g_stats.candidates, 1);

    size_t size = (size_t)st.st_size;
    buf = malloc(size ? size : 1);
    if (buf == NULL) {
        log_error("%s: out of memory reading %zu bytes", rel, size);
        atomic_fetch_add(&g_stats.failed, 1);
        goto out_close;
    }
    ssize_t got = read_full(fd, buf, size);
    if (got < 0) {
        log_error("%s: read: %s", rel, strerror(errno));
        atomic_fetch_add(&g_stats.failed, 1);
        goto out_close;
    }
    unsigned char extra;
    ssize_t more = read_full(fd, &extra, 1);
    if ((size_t)got != size || more != 0 || fstat(fd, &st2) != 0 || !same_version(&st, &st2)) {
        log_info("%s: changed while being read; will retry on a later run", rel);
        atomic_fetch_add(&g_stats.changed, 1);
        goto out_close;
    }
    close(fd);
    fd = -1;

    const char *ctype, *cenc;
    tile_content_meta(rel, o->content_encoding, &ctype, &cenc);

    if (o->dry_run) {
        log_info("[dry-run] would upload %s (%zu bytes, %s%s%s) and delete it", key, size, ctype,
                 cenc ? ", encoding " : "", cenc ? cenc : "");
        goto out;
    }

    /* Keep the bucket under --max-bucket-size: reserve before uploading. */
    if (!quota_reserve((unsigned long long)size)) {
        log_debug("%s: would exceed the bucket size limit; kept locally", rel);
        goto out;
    }

    enum s3_result r = S3_FAILED;
    char err[512] = "";
    bool attempted = false;
    for (int attempt = 1;; attempt++) {
        if (cycle_should_stop()) {
            r = S3_RETRYABLE; /* interrupted: not a failure, the file stays */
            break;
        }
        attempted = true;
        r = s3_put_object(c, key, buf, size, ctype, cenc, err, sizeof err);
        if (r != S3_RETRYABLE || attempt >= o->retries || cycle_should_stop())
            break;
        long long delay = attempt >= 6 ? 30 : (1LL << (attempt - 1));
        log_warn("%s: upload attempt %d/%d failed (%s); retrying in %llds", rel, attempt, o->retries, err,
                 delay);
        sleep_interruptible(delay);
    }
    free(buf);
    buf = NULL;
    if (r == S3_OK) {
        quota_commit((unsigned long long)size);
    } else {
        quota_release((unsigned long long)size);
        if (r == S3_RETRYABLE && attempted)
            quota_mark_uncertain(); /* the PUT may have landed anyway */
    }

    if (r != S3_OK && r != S3_FATAL && cycle_should_stop())
        return; /* aborted by a shutdown, not a real failure */

    switch (r) {
    case S3_OK:
        atomic_store(&g_fail_streak, 0);
        atomic_fetch_add(&g_stats.uploaded, 1);
        atomic_fetch_add(&g_stats.bytes_uploaded, (unsigned long long)size);
        break;
    case S3_FATAL:
        if (!atomic_exchange(&g_fatal, true))
            log_error("%s: upload failed: %s. This looks like a configuration problem "
                      "(credentials, bucket, endpoint or system clock); stopping.", rel, err);
        atomic_fetch_add(&g_stats.failed, 1);
        request_stop();
        return;
    default:
        log_error("%s: upload failed: %s; kept locally", rel, err);
        atomic_fetch_add(&g_stats.failed, 1);
        note_upload_failure();
        return;
    }

    safe_delete(path, rel, &st);
    return;

out_close:
    if (fd >= 0)
        close(fd);
out:
    free(buf);
}

bool offload_recover_leftover(const struct offload_opts *o, const char *path)
{
    size_t len = strlen(path);
    if (len < sizeof TMP_EXT || strcmp(path + len - (sizeof TMP_EXT - 1), TMP_EXT) != 0)
        return false;

    /* Find the last TMP_TAG; what follows must look like "<token>-<seq>". */
    const char *tag = NULL;
    for (const char *p = path; (p = strstr(p, TMP_TAG)) != NULL; p++)
        tag = p;
    if (tag == NULL)
        return false;
    const char *id = tag + sizeof TMP_TAG - 1;
    size_t idlen = len - (size_t)(id - path) - (sizeof TMP_EXT - 1);
    if (idlen == 0)
        return false;
    for (size_t i = 0; i < idlen; i++)
        if (!((id[i] >= '0' && id[i] <= '9') || (id[i] >= 'a' && id[i] <= 'f') || id[i] == '-'))
            return false;

    char orig[PATH_MAX];
    size_t olen = (size_t)(tag - path);
    if (olen >= sizeof orig || olen <= o->root_len + 1)
        return false;
    memcpy(orig, path, olen);
    orig[olen] = '\0';
    const char *rel = orig + o->root_len + 1;
    if (tile_classify(rel) == TILE_NONE)
        return false; /* we only ever create temporary names for tiles */

    size_t tl = strlen(g_token);
    if (idlen > tl && memcmp(id, g_token, tl) == 0 && id[tl] == '-')
        return true; /* created by this very scan: its worker owns it */

    if (o->dry_run) {
        log_info("[dry-run] would restore %s left behind by an interrupted run", rel);
        return true;
    }

    if (move_back(path, orig) == 0) {
        log_warn("%s: restored after an interrupted run", rel);
        atomic_fetch_add(&g_stats.recovered, 1);
    } else if (errno == EEXIST) {
        /* A newer tile was written while ours was set aside. */
        if (unlink(path) == 0) {
            log_warn("%s: discarded stale copy left by an interrupted run", rel);
            atomic_fetch_add(&g_stats.recovered, 1);
        } else
            log_error("%s: could not remove stale temporary file: %s", rel, strerror(errno));
    } else if (errno != ENOENT) {
        log_error("%s: could not restore temporary file: %s", rel, strerror(errno));
    }
    return true;
}
