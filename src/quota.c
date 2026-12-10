/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "quota.h"
#include "util.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static unsigned long long g_limit;
static unsigned long long g_used;
static unsigned long long g_reserved;
static atomic_bool g_full;
static atomic_bool g_uncertain;

void quota_mark_uncertain(void) { atomic_store(&g_uncertain, true); }
bool quota_uncertain(void) { return atomic_load(&g_uncertain); }

void quota_init(unsigned long long limit, unsigned long long used)
{
    pthread_mutex_lock(&g_mu);
    g_limit = limit;
    g_used = used;
    g_reserved = 0;
    atomic_store(&g_full, limit > 0 && used >= limit);
    atomic_store(&g_uncertain, false);
    pthread_mutex_unlock(&g_mu);
}

bool quota_enabled(void)
{
    pthread_mutex_lock(&g_mu);
    bool on = g_limit > 0;
    pthread_mutex_unlock(&g_mu);
    return on;
}

unsigned long long quota_limit(void)
{
    pthread_mutex_lock(&g_mu);
    unsigned long long v = g_limit;
    pthread_mutex_unlock(&g_mu);
    return v;
}

unsigned long long quota_used(void)
{
    pthread_mutex_lock(&g_mu);
    unsigned long long v = g_used;
    pthread_mutex_unlock(&g_mu);
    return v;
}

bool quota_full(void) { return atomic_load(&g_full); }

bool quota_reserve(unsigned long long n)
{
    pthread_mutex_lock(&g_mu);
    bool ok = true;
    if (g_limit > 0) {
        unsigned long long committed = g_used + g_reserved;
        ok = committed <= g_limit && n <= g_limit - committed;
        if (ok)
            g_reserved += n;
        else
            atomic_store(&g_full, true);
    }
    pthread_mutex_unlock(&g_mu);
    return ok;
}

void quota_commit(unsigned long long n)
{
    pthread_mutex_lock(&g_mu);
    if (g_limit > 0) {
        g_reserved -= n < g_reserved ? n : g_reserved;
        g_used += n;
    }
    pthread_mutex_unlock(&g_mu);
}

void quota_release(unsigned long long n)
{
    pthread_mutex_lock(&g_mu);
    if (g_limit > 0)
        g_reserved -= n < g_reserved ? n : g_reserved;
    pthread_mutex_unlock(&g_mu);
}

/* ------------------------------------------------------------------------ */

static int mkdir_p(const char *path, mode_t mode)
{
    char buf[PATH_MAX];
    if (snprintf(buf, sizeof buf, "%s", path) >= (int)sizeof buf) {
        errno = ENAMETOOLONG;
        return -1;
    }
    for (char *p = buf + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(buf, 0755) != 0 && errno != EEXIST)
            return -1;
        *p = '/';
    }
    if (mkdir(buf, mode) != 0 && errno != EEXIST)
        return -1;
    struct stat st;
    if (stat(buf, &st) != 0)
        return -1;
    if (!S_ISDIR(st.st_mode)) {
        errno = ENOTDIR;
        return -1;
    }
    return 0;
}

int quota_state_dir(const char *cli, char *out, size_t outsz)
{
    int n = -1;
    const char *env;
    if (cli != NULL && *cli != '\0') {
        n = snprintf(out, outsz, "%s", cli);
    } else if ((env = getenv("STATE_DIRECTORY")) != NULL && *env == '/') {
        /* systemd may pass several directories separated by ':'. */
        size_t len = strcspn(env, ":");
        n = snprintf(out, outsz, "%.*s", (int)len, env);
    } else if ((env = getenv("XDG_STATE_HOME")) != NULL && *env == '/') {
        n = snprintf(out, outsz, "%s/bluemap-r2-offload", env);
    } else if ((env = getenv("HOME")) != NULL && *env == '/') {
        n = snprintf(out, outsz, "%s/.local/state/bluemap-r2-offload", env);
    } else {
        log_error("cannot choose a state directory (no HOME); use --state-dir");
        return -1;
    }
    if (n < 0 || (size_t)n >= outsz) {
        log_error("state directory path is too long");
        return -1;
    }
    if (mkdir_p(out, 0700) != 0) {
        log_error("cannot create state directory %s: %s", out, strerror(errno));
        return -1;
    }
    return 0;
}

int quota_lock(const char *dir, const char *bucket)
{
    char path[PATH_MAX];
    if (snprintf(path, sizeof path, "%s/usage-%s.lock", dir, bucket) >= (int)sizeof path) {
        log_error("state directory path is too long");
        return -1;
    }
    int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        log_error("cannot open %s: %s", path, strerror(errno));
        return -1;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        int e = errno;
        close(fd);
        if (e == EWOULDBLOCK)
            return -2;
        log_error("cannot lock %s: %s", path, strerror(e));
        return -1;
    }
    return fd;
}

int quota_state_load(const char *path, struct quota_state *st)
{
    memset(st, 0, sizeof *st);
    FILE *f = fopen(path, "re");
    if (f == NULL) {
        if (errno == ENOENT)
            return 1;
        log_error("cannot read %s: %s", path, strerror(errno));
        return -1;
    }
    char line[1024];
    int version = 0, fields = 0;
    bool bad = false;
    while (fgets(line, sizeof line, f) != NULL) {
        size_t l = strlen(line);
        if (l == 0 || line[l - 1] != '\n') {
            bad = true;
            break;
        }
        line[l - 1] = '\0';
        char *eq = strchr(line, '=');
        if (eq == NULL) {
            bad = true;
            break;
        }
        *eq = '\0';
        const char *k = line, *v = eq + 1;
        char *end;
        errno = 0;
        if (strcmp(k, "version") == 0) {
            version = atoi(v);
        } else if (strcmp(k, "endpoint") == 0) {
            snprintf(st->endpoint, sizeof st->endpoint, "%s", v);
            fields |= 1;
        } else if (strcmp(k, "bucket") == 0) {
            snprintf(st->bucket, sizeof st->bucket, "%s", v);
            fields |= 2;
        } else if (strcmp(k, "bytes") == 0) {
            st->bytes = strtoull(v, &end, 10);
            bad |= errno != 0 || *end != '\0' || *v < '0' || *v > '9';
            fields |= 4;
        } else if (strcmp(k, "objects") == 0) {
            st->objects = strtoull(v, &end, 10);
            bad |= errno != 0 || *end != '\0';
        } else if (strcmp(k, "synced") == 0) {
            st->synced = strtoll(v, &end, 10);
            bad |= errno != 0 || *end != '\0' || *v < '0' || *v > '9';
            fields |= 8;
        } else if (strcmp(k, "clean") == 0) {
            st->clean = strcmp(v, "1") == 0;
            fields |= 16;
        }
        if (bad)
            break;
    }
    fclose(f);
    if (bad || version != 1 || fields != 31) {
        log_warn("ignoring unreadable state file %s", path);
        memset(st, 0, sizeof *st);
        return -1;
    }
    return 0;
}

int quota_state_save(const char *path, const struct quota_state *st)
{
    char tmp[PATH_MAX];
    if (snprintf(tmp, sizeof tmp, "%s.tmp", path) >= (int)sizeof tmp) {
        log_error("state file path is too long");
        return -1;
    }
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        log_error("cannot write %s: %s", tmp, strerror(errno));
        return -1;
    }
    char buf[1024];
    int n = snprintf(buf, sizeof buf,
                     "version=1\nendpoint=%s\nbucket=%s\nbytes=%llu\nobjects=%llu\nsynced=%lld\nclean=%d\n",
                     st->endpoint, st->bucket, st->bytes, st->objects, st->synced, st->clean ? 1 : 0);
    bool ok = n > 0 && (size_t)n < sizeof buf;
    for (size_t off = 0; ok && off < (size_t)n;) {
        ssize_t w = write(fd, buf + off, (size_t)n - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            ok = false;
            break;
        }
        off += (size_t)w;
    }
    if (ok && fsync(fd) != 0)
        ok = false;
    int saved = errno;
    errno = 0;
    if (close(fd) != 0)
        ok = false;
    if (ok && rename(tmp, path) != 0)
        ok = false;
    if (!ok) {
        log_error("cannot save state file %s: %s", path, strerror(errno ? errno : saved));
        unlink(tmp);
        return -1;
    }
    /* Make the rename itself durable: after a power cut an old "clean"
     * state must not come back, or uploads of this run would be forgotten. */
    char dir[PATH_MAX];
    snprintf(dir, sizeof dir, "%s", path);
    char *slash = strrchr(dir, '/');
    if (slash != NULL) {
        *(slash == dir ? slash + 1 : slash) = '\0';
        int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dfd < 0 || fsync(dfd) != 0) {
            log_error("cannot sync state directory %s: %s", dir, strerror(errno));
            if (dfd >= 0)
                close(dfd);
            return -1;
        }
        close(dfd);
    }
    return 0;
}
