/* SPDX-License-Identifier: MIT
 *
 * bluemap-r2-offload: uploads BlueMap tiles that have not been modified for
 * a while to Cloudflare R2 and removes the local copy.
 */
#define _GNU_SOURCE
#include "offload.h"
#include "quota.h"
#include "s3.h"
#include "tile.h"
#include "util.h"

#include <curl/curl.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <getopt.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <time.h>
#include <unistd.h>

#define DEFAULT_CONFIG "/etc/bluemap-r2-offload.conf"
/* 9.5 GB (decimal): leaves a margin under the 10 GB of R2's free tier. */
#define DEFAULT_MAX_BUCKET_SIZE "9.5GB"
#define QUEUE_CAPACITY 4096
#define MAX_JOBS 64

enum exit_code {
    EXIT_OK = 0,
    EXIT_SOME_FAILED = 1,
    EXIT_USAGE = 2,
    EXIT_FATAL = 3,
    EXIT_LOCKED = 4,
};

/* ------------------------------------------------------------------------ */
/* Configuration                                                            */
/* ------------------------------------------------------------------------ */

struct app_config {
    char account_id[128];
    char endpoint[512];
    char prefix[512];
    char max_bucket_size[32];
    char state_dir[1024];
    struct s3_config s3;
};

struct cfg_key {
    const char *name;
    const char *env;
    size_t offset;
    size_t size;
};

#define CFG_FIELD(f) offsetof(struct app_config, f), sizeof(((struct app_config *)0)->f)

static const struct cfg_key cfg_keys[] = {
    {"account_id", "R2_ACCOUNT_ID", CFG_FIELD(account_id)},
    {"access_key_id", "R2_ACCESS_KEY_ID", CFG_FIELD(s3.access_key)},
    {"secret_access_key", "R2_SECRET_ACCESS_KEY", CFG_FIELD(s3.secret_key)},
    {"bucket", "R2_BUCKET", CFG_FIELD(s3.bucket)},
    {"endpoint", "R2_ENDPOINT", CFG_FIELD(endpoint)},
    {"region", "R2_REGION", CFG_FIELD(s3.region)},
    {"prefix", "R2_PREFIX", CFG_FIELD(prefix)},
    {"ca_bundle", "R2_CA_BUNDLE", CFG_FIELD(s3.ca_bundle)},
    {"max_bucket_size", "R2_MAX_BUCKET_SIZE", CFG_FIELD(max_bucket_size)},
    {"state_dir", "R2_STATE_DIR", CFG_FIELD(state_dir)},
};

static const struct cfg_key *find_key(const char *name)
{
    for (size_t i = 0; i < sizeof cfg_keys / sizeof cfg_keys[0]; i++)
        if (strcmp(cfg_keys[i].name, name) == 0)
            return &cfg_keys[i];
    return NULL;
}

static int set_value(struct app_config *cfg, const struct cfg_key *k, const char *value, const char *origin)
{
    if (strlen(value) >= k->size) {
        log_error("%s: value of '%s' is too long", origin, k->name);
        return -1;
    }
    for (const unsigned char *p = (const unsigned char *)value; *p; p++)
        if (*p < 0x20 || *p == 0x7f) {
            log_error("%s: value of '%s' contains control characters", origin, k->name);
            return -1;
        }
    char *dst = (char *)cfg + k->offset;
    strcpy(dst, value);
    return 0;
}

static char *trim(char *s)
{
    while (*s == ' ' || *s == '\t')
        s++;
    char *e = s + strlen(s);
    while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == '\n'))
        e--;
    *e = '\0';
    return s;
}

/* Reads "key = value" lines. Blank lines and lines starting with '#' are
 * ignored; values may be wrapped in matching single or double quotes. */
static int load_config_file(struct app_config *cfg, const char *path, bool must_exist)
{
    FILE *f = fopen(path, "re");
    if (f == NULL) {
        if (!must_exist && errno == ENOENT)
            return 0;
        log_error("cannot open config file %s: %s", path, strerror(errno));
        return -1;
    }

    struct stat st;
    bool loose_perms = fstat(fileno(f), &st) == 0 && (st.st_mode & (S_IRWXG | S_IRWXO)) != 0;
    bool has_secret = false;
    int rc = 0;
    char *line = NULL;
    size_t cap = 0;
    unsigned lineno = 0;

    while (getline(&line, &cap, f) != -1) {
        lineno++;
        char origin[600];
        snprintf(origin, sizeof origin, "%s:%u", path, lineno);
        char *s = trim(line);
        if (*s == '\0' || *s == '#')
            continue;
        char *eq = strchr(s, '=');
        if (eq == NULL) {
            log_error("%s: expected 'key = value'", origin);
            rc = -1;
            break;
        }
        *eq = '\0';
        char *key = trim(s);
        char *value = trim(eq + 1);
        size_t vl = strlen(value);
        if (vl >= 2 && (value[0] == '"' || value[0] == '\'') && value[vl - 1] == value[0]) {
            value[vl - 1] = '\0';
            value++;
        }
        const struct cfg_key *k = find_key(key);
        if (k == NULL) {
            log_error("%s: unknown setting '%s'", origin, key);
            rc = -1;
            break;
        }
        if (set_value(cfg, k, value, origin) != 0) {
            rc = -1;
            break;
        }
        if (strcmp(key, "secret_access_key") == 0)
            has_secret = true;
    }
    if (rc == 0 && ferror(f)) {
        log_error("error reading %s", path);
        rc = -1;
    }
    if (line != NULL) {
        explicit_bzero(line, cap);
        free(line);
    }
    fclose(f);

    if (rc == 0 && has_secret && loose_perms)
        log_warn("%s contains a secret but is accessible by other users; run: chmod 600 %s", path, path);
    return rc;
}

static int load_env(struct app_config *cfg)
{
    for (size_t i = 0; i < sizeof cfg_keys / sizeof cfg_keys[0]; i++) {
        const char *v = getenv(cfg_keys[i].env);
        if (v != NULL && *v != '\0' && set_value(cfg, &cfg_keys[i], v, cfg_keys[i].env) != 0)
            return -1;
    }
    return 0;
}

static bool charset_ok(const char *s, const char *extra)
{
    if (*s == '\0')
        return false;
    for (; *s; s++)
        if (!((*s >= 'a' && *s <= 'z') || (*s >= '0' && *s <= '9') || strchr(extra, *s) != NULL))
            return false;
    return true;
}

static int finalize_config(struct app_config *cfg, bool need_credentials)
{
    /* Prefix: no leading slash, exactly one trailing slash when non-empty. */
    char *p = cfg->prefix;
    while (*p == '/')
        p++;
    memmove(cfg->prefix, p, strlen(p) + 1);
    size_t pl = strlen(cfg->prefix);
    while (pl > 0 && cfg->prefix[pl - 1] == '/')
        cfg->prefix[--pl] = '\0';
    if (pl > 0) {
        if (pl + 2 > sizeof cfg->prefix) {
            log_error("prefix is too long");
            return -1;
        }
        for (char *seg = cfg->prefix; seg != NULL;) {
            char *slash = strchr(seg, '/');
            size_t sl = slash ? (size_t)(slash - seg) : strlen(seg);
            if (sl == 0 || (sl == 1 && seg[0] == '.') || (sl == 2 && seg[0] == '.' && seg[1] == '.')) {
                log_error("prefix must not contain empty, '.' or '..' segments");
                return -1;
            }
            seg = slash ? slash + 1 : NULL;
        }
        strcat(cfg->prefix, "/");
    }

    if (cfg->s3.region[0] == '\0')
        strcpy(cfg->s3.region, "auto");
    if (!charset_ok(cfg->s3.region, "-")) {
        log_error("invalid region '%s'", cfg->s3.region);
        return -1;
    }

    if (!need_credentials)
        return 0;

    char err[600];
    if (cfg->endpoint[0] != '\0') {
        if (s3_parse_endpoint(&cfg->s3, cfg->endpoint, err, sizeof err) != 0) {
            log_error("%s", err);
            return -1;
        }
    } else if (cfg->account_id[0] != '\0') {
        for (const char *c = cfg->account_id; *c; c++)
            if (!((*c >= '0' && *c <= '9') || (*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z'))) {
                log_error("invalid account_id '%s'", cfg->account_id);
                return -1;
            }
        char url[300];
        snprintf(url, sizeof url, "https://%s.r2.cloudflarestorage.com", cfg->account_id);
        if (s3_parse_endpoint(&cfg->s3, url, err, sizeof err) != 0) {
            log_error("%s", err);
            return -1;
        }
    } else {
        log_error("missing account_id (or endpoint)");
        return -1;
    }

    if (strncmp(cfg->s3.endpoint, "http://", 7) == 0)
        log_warn("endpoint uses plain http://: tiles are sent unencrypted");

    size_t bl = strlen(cfg->s3.bucket);
    if (bl < 3 || bl > 63 || !charset_ok(cfg->s3.bucket, "-") || cfg->s3.bucket[0] == '-' ||
        cfg->s3.bucket[bl - 1] == '-') {
        log_error("missing or invalid bucket name '%s' (3-63 characters: a-z, 0-9, '-')", cfg->s3.bucket);
        return -1;
    }
    if (cfg->s3.access_key[0] == '\0' || cfg->s3.secret_key[0] == '\0') {
        log_error("missing access_key_id / secret_access_key");
        return -1;
    }
    for (const char *c = cfg->s3.access_key; *c; c++)
        if (*c == ' ' || *c == '/' || *c == ',' || *c == '=') {
            log_error("invalid access_key_id");
            return -1;
        }
    return 0;
}

/* ------------------------------------------------------------------------ */
/* Work queue                                                               */
/* ------------------------------------------------------------------------ */

struct queue {
    pthread_mutex_t mu;
    pthread_cond_t not_empty;
    pthread_cond_t not_full;
    char *items[QUEUE_CAPACITY];
    size_t head;
    size_t count;
    bool closed;
};

static void deadline_in(struct timespec *ts, long ms)
{
    clock_gettime(CLOCK_MONOTONIC, ts);
    ts->tv_nsec += ms * 1000000L;
    ts->tv_sec += ts->tv_nsec / 1000000000L;
    ts->tv_nsec %= 1000000000L;
}

static int queue_init(struct queue *q)
{
    memset(q, 0, sizeof *q);
    pthread_condattr_t ca;
    if (pthread_mutex_init(&q->mu, NULL) != 0 || pthread_condattr_init(&ca) != 0)
        return -1;
    pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
    int rc = (pthread_cond_init(&q->not_empty, &ca) != 0 || pthread_cond_init(&q->not_full, &ca) != 0) ? -1 : 0;
    pthread_condattr_destroy(&ca);
    return rc;
}

static void queue_destroy(struct queue *q)
{
    while (q->count > 0) {
        free(q->items[q->head]);
        q->head = (q->head + 1) % QUEUE_CAPACITY;
        q->count--;
    }
    pthread_cond_destroy(&q->not_empty);
    pthread_cond_destroy(&q->not_full);
    pthread_mutex_destroy(&q->mu);
}

/* Blocks while the queue is full. Returns -1 once the scan must stop. The
 * timed waits let us notice stops requested from a signal handler, which
 * cannot touch condition variables. */
static int queue_push(struct queue *q, char *item)
{
    pthread_mutex_lock(&q->mu);
    while (q->count == QUEUE_CAPACITY && !cycle_should_stop()) {
        struct timespec ts;
        deadline_in(&ts, 200);
        pthread_cond_timedwait(&q->not_full, &q->mu, &ts);
    }
    if (cycle_should_stop()) {
        pthread_mutex_unlock(&q->mu);
        return -1;
    }
    q->items[(q->head + q->count) % QUEUE_CAPACITY] = item;
    q->count++;
    pthread_cond_signal(&q->not_empty);
    pthread_mutex_unlock(&q->mu);
    return 0;
}

/* Returns NULL when the queue is closed and drained, or when the scan must stop. */
static char *queue_pop(struct queue *q)
{
    char *item = NULL;
    pthread_mutex_lock(&q->mu);
    while (q->count == 0 && !q->closed && !cycle_should_stop()) {
        struct timespec ts;
        deadline_in(&ts, 200);
        pthread_cond_timedwait(&q->not_empty, &q->mu, &ts);
    }
    if (q->count > 0 && !cycle_should_stop()) {
        item = q->items[q->head];
        q->head = (q->head + 1) % QUEUE_CAPACITY;
        q->count--;
        pthread_cond_signal(&q->not_full);
    }
    pthread_mutex_unlock(&q->mu);
    return item;
}

static void queue_close(struct queue *q)
{
    pthread_mutex_lock(&q->mu);
    q->closed = true;
    pthread_cond_broadcast(&q->not_empty);
    pthread_mutex_unlock(&q->mu);
}

/* ------------------------------------------------------------------------ */
/* Scan                                                                     */
/* ------------------------------------------------------------------------ */

static struct offload_opts g_opts;
static struct app_config g_cfg;
static struct queue g_queue;
static time_t g_scan_now;
static unsigned long long g_max_files;
static unsigned long long g_queued;
static bool g_limit_hit;

static unsigned long long g_quota_limit;
static long long g_resync_interval = 24 * 3600;
static bool g_force_resync;
static char g_state_path[PATH_MAX];
static struct quota_state g_qstate;

static void fmt_bytes(unsigned long long b, char *out, size_t outsz);

/* Before a scan: find out how full the bucket is, from the saved state when
 * it is recent and was closed cleanly, otherwise by listing the bucket.
 * Returns true to go on with the scan; otherwise *rc says how to finish. */
static bool quota_begin(int *rc)
{
    *rc = EXIT_OK;
    quota_init(0, 0); /* nothing carried over from a previous scan */
    if (g_opts.dry_run || g_quota_limit == 0)
        return true;

    struct quota_state *st = &g_qstate;
    long long now = (long long)time(NULL);
    int lr = quota_state_load(g_state_path, st);
    const char *why = NULL;
    if (g_force_resync)
        why = "--resync";
    else if (lr != 0)
        why = "no saved state";
    else if (strcmp(st->endpoint, g_cfg.s3.endpoint) != 0 || strcmp(st->bucket, g_cfg.s3.bucket) != 0)
        why = "different bucket";
    else if (!st->clean)
        why = "previous run did not finish cleanly";
    else if (st->synced > now || now - st->synced >= g_resync_interval)
        why = "periodic check";

    if (why != NULL) {
        log_info("measuring bucket usage (%s)...", why);
        s3_client *c = s3_client_new(&g_cfg.s3);
        if (c == NULL) {
            log_error("failed to initialise HTTP client");
            *rc = EXIT_FATAL;
            return false;
        }
        unsigned long long bytes = 0, objects = 0;
        char err[512] = "";
        enum s3_result r = s3_bucket_usage(c, g_opts.retries, &bytes, &objects, err, sizeof err);
        s3_client_free(c);
        if (r != S3_OK) {
            if (stop_requested())
                return false; /* interrupted by a signal */
            log_error("cannot measure the bucket size (%s); nothing will be uploaded", err);
            if (r == S3_FATAL) {
                atomic_store(&g_fatal, true);
                request_stop();
                *rc = EXIT_FATAL;
            } else {
                *rc = EXIT_SOME_FAILED;
            }
            return false;
        }
        memset(st, 0, sizeof *st);
        snprintf(st->endpoint, sizeof st->endpoint, "%s", g_cfg.s3.endpoint);
        snprintf(st->bucket, sizeof st->bucket, "%s", g_cfg.s3.bucket);
        st->bytes = bytes;
        st->objects = objects;
        st->synced = now;
        g_force_resync = false;
    }

    /* Mark the state dirty before uploading anything: if this run dies,
     * the next one will not trust a total that misses its uploads. */
    st->clean = false;
    if (quota_state_save(g_state_path, st) != 0) {
        log_error("cannot record bucket usage; nothing will be uploaded");
        *rc = EXIT_SOME_FAILED;
        return false;
    }
    quota_init(g_quota_limit, st->bytes);

    char used[32], limit[32];
    fmt_bytes(st->bytes, used, sizeof used);
    fmt_bytes(g_quota_limit, limit, sizeof limit);
    if (quota_full()) {
        log_warn("bucket already holds %s, the limit is %s: nothing will be uploaded", used, limit);
        return false;
    }
    log_info("bucket usage: %s of %s", used, limit);
    return true;
}

/* After a scan: save the new estimate. It stays "dirty" when some upload
 * ended in an unknown state, so that the next run lists the bucket. */
static void quota_end(void)
{
    if (!quota_enabled())
        return;
    g_qstate.bytes = quota_used();
    g_qstate.clean = !quota_uncertain();
    quota_state_save(g_state_path, &g_qstate);
    if (quota_full()) {
        char used[32], limit[32];
        fmt_bytes(quota_used(), used, sizeof used);
        fmt_bytes(quota_limit(), limit, sizeof limit);
        log_warn("bucket size limit reached (%s of %s): the remaining tiles stay local", used, limit);
    }
}

static int walk_cb(const char *fpath, const struct stat *sb, int type, struct FTW *ftw)
{
    (void)ftw;
    if (cycle_should_stop() || quota_full())
        return FTW_STOP;

    switch (type) {
    case FTW_F:
        break;
    case FTW_DNR:
        log_warn("cannot read directory %s", fpath);
        return FTW_CONTINUE;
    case FTW_NS:
        log_warn("cannot stat %s", fpath);
        return FTW_CONTINUE;
    default: /* directories, symlinks (never followed: FTW_PHYS) */
        return FTW_CONTINUE;
    }

    if (!S_ISREG(sb->st_mode))
        return FTW_CONTINUE;
    if (strncmp(fpath, g_opts.root, g_opts.root_len) != 0 || fpath[g_opts.root_len] != '/')
        return FTW_CONTINUE;

    if (offload_recover_leftover(&g_opts, fpath))
        return FTW_CONTINUE;

    const char *rel = fpath + g_opts.root_len + 1;
    enum tile_kind kind = tile_classify(rel);
    if (kind == TILE_NONE || (kind == TILE_LOWRES && !g_opts.include_lowres))
        return FTW_CONTINUE;

    atomic_fetch_add(&g_stats.tiles_seen, 1);
    if ((long long)g_scan_now - (long long)sb->st_mtime < g_opts.min_age)
        return FTW_CONTINUE;

    if (g_max_files > 0 && g_queued >= g_max_files) {
        g_limit_hit = true;
        return FTW_STOP;
    }

    char *dup = strdup(fpath);
    if (dup == NULL) {
        log_error("out of memory");
        request_stop();
        return FTW_STOP;
    }
    if (queue_push(&g_queue, dup) != 0) {
        free(dup);
        return FTW_STOP;
    }
    g_queued++;
    return FTW_CONTINUE;
}

static void *worker_main(void *arg)
{
    (void)arg;
    s3_client *c = NULL;
    if (!g_opts.dry_run) {
        c = s3_client_new(&g_cfg.s3);
        if (c == NULL) {
            log_error("failed to initialise HTTP client");
            atomic_store(&g_fatal, true);
            request_stop();
            return NULL;
        }
    }
    char *path;
    while ((path = queue_pop(&g_queue)) != NULL) {
        offload_file(&g_opts, c, path);
        free(path);
    }
    s3_client_free(c);
    return NULL;
}

static void fmt_bytes(unsigned long long b, char *out, size_t outsz)
{
    const char *units[] = {"B", "KiB", "MiB", "GiB", "TiB"};
    double v = (double)b;
    int u = 0;
    while (v >= 1024 && u < 4) {
        v /= 1024;
        u++;
    }
    snprintf(out, outsz, u == 0 ? "%.0f %s" : "%.1f %s", v, units[u]);
}

static void reset_stats(void)
{
    atomic_store(&g_stats.tiles_seen, 0);
    atomic_store(&g_stats.candidates, 0);
    atomic_store(&g_stats.uploaded, 0);
    atomic_store(&g_stats.bytes_uploaded, 0);
    atomic_store(&g_stats.deleted, 0);
    atomic_store(&g_stats.bytes_freed, 0);
    atomic_store(&g_stats.changed, 0);
    atomic_store(&g_stats.failed, 0);
    atomic_store(&g_stats.recovered, 0);
}

static int run_cycle(int jobs, unsigned long generation)
{
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    reset_stats();
    clear_cycle_abort();
    offload_begin_cycle(generation);
    g_queued = 0;
    g_limit_hit = false;

    int qrc;
    if (!quota_begin(&qrc)) {
        if (qrc == EXIT_OK)
            quota_end(); /* full or interrupted: keep the state clean */
        return qrc;
    }

    if (queue_init(&g_queue) != 0) {
        log_error("failed to initialise work queue");
        return EXIT_FATAL;
    }

    pthread_t threads[MAX_JOBS];
    int started = 0;
    for (int i = 0; i < jobs; i++) {
        int e = pthread_create(&threads[i], NULL, worker_main, NULL);
        if (e != 0) {
            log_error("pthread_create: %s", strerror(e));
            break;
        }
        started++;
    }

    bool walk_error = false;
    if (started == 0) {
        request_stop();
        atomic_store(&g_fatal, true);
    } else {
        g_scan_now = time(NULL);
        log_info("scanning %s%s", g_opts.root, g_opts.dry_run ? " (dry run)" : "");
        int r = nftw(g_opts.root, walk_cb, 64, FTW_PHYS | FTW_ACTIONRETVAL);
        if (r == -1) {
            log_error("cannot scan %s: %s", g_opts.root, strerror(errno));
            walk_error = true;
        }
    }

    queue_close(&g_queue);
    for (int i = 0; i < started; i++)
        pthread_join(threads[i], NULL);
    queue_destroy(&g_queue); /* frees what was left after a stop */
    clear_cycle_abort(); /* a failed scan must not cut the daemon's sleep short */
    quota_end();

    clock_gettime(CLOCK_MONOTONIC, &t1);
    double secs = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;

    char up[32], freed[32];
    fmt_bytes(atomic_load(&g_stats.bytes_uploaded), up, sizeof up);
    fmt_bytes(atomic_load(&g_stats.bytes_freed), freed, sizeof freed);
    unsigned long long failed = atomic_load(&g_stats.failed);

    if (g_opts.dry_run)
        log_info("dry run finished in %.1fs: %llu tiles seen, %llu would be offloaded", secs,
                 atomic_load(&g_stats.tiles_seen), atomic_load(&g_stats.candidates));
    else
        log_info("scan finished in %.1fs: %llu tiles seen, %llu eligible, %llu uploaded (%s), "
                 "%llu deleted (%s freed), %llu changed meanwhile, %llu failed, %llu recovered",
                 secs, atomic_load(&g_stats.tiles_seen), atomic_load(&g_stats.candidates),
                 atomic_load(&g_stats.uploaded), up, atomic_load(&g_stats.deleted), freed,
                 atomic_load(&g_stats.changed), failed, atomic_load(&g_stats.recovered));
    if (g_limit_hit)
        log_info("stopped early: --max-files limit of %llu reached", g_max_files);
    if (atomic_load(&g_stats.tiles_seen) == 0 && !walk_error && !stop_requested())
        log_warn("no BlueMap tiles found under %s. Expected <map>/tiles/0/x.../z....prbm[.gz] "
                 "(pass bluemap/web or bluemap/web/maps); symbolic links are not followed, so "
                 "pass the real path of a symlinked maps directory.", g_opts.root);

    if (atomic_load(&g_fatal))
        return EXIT_FATAL;
    if (failed > 0 || walk_error)
        return EXIT_SOME_FAILED;
    return EXIT_OK;
}

/* ------------------------------------------------------------------------ */
/* main                                                                     */
/* ------------------------------------------------------------------------ */

static atomic_int g_signal;

static void on_signal(int sig)
{
    if (atomic_exchange(&g_signal, sig) != 0) {
        /* Second signal: the user insists. Interrupted temporary files are
         * restored by the next run. */
        static const char msg[] = "forced exit\n";
        ssize_t ignored = write(STDERR_FILENO, msg, sizeof msg - 1);
        (void)ignored;
        _exit(128 + sig);
    }
    request_stop();
}

static void usage(FILE *out)
{
    fprintf(out,
            "Usage: bluemap-r2-offload [OPTIONS] WEBROOT\n"
            "\n"
            "Uploads BlueMap hires tiles under WEBROOT (usually bluemap/web) that have not\n"
            "been modified for --min-age to Cloudflare R2, then deletes the local copy.\n"
            "Object keys are the paths relative to WEBROOT, e.g. maps/world/tiles/0/x1/z2.prbm.gz\n"
            "\n"
            "Options:\n"
            "  -c, --config FILE       configuration file (default: " DEFAULT_CONFIG " if present)\n"
            "  -a, --min-age DURATION  minimum time since last modification (default: 24h)\n"
            "                          units: s, m, h, d; a bare number means hours\n"
            "  -j, --jobs N            parallel uploads, 1-%d (default: 4)\n"
            "  -n, --dry-run           only report what would be done\n"
            "  -p, --prefix PREFIX     prefix for object keys (overrides config)\n"
            "      --include-lowres    also offload lowres tiles (tiles/1+); see README first!\n"
            "      --content-encoding  store compressed tiles with Content-Encoding metadata\n"
            "      --max-size SIZE     skip files larger than SIZE (default: 64M)\n"
            "      --max-files N       offload at most N files per scan (default: unlimited)\n"
            "      --retries N         upload attempts per file, 1-20 (default: 5)\n"
            "      --max-bucket-size SIZE  never let the bucket grow beyond SIZE\n"
            "                          (default: " DEFAULT_MAX_BUCKET_SIZE "; 0 = no limit). GB/MB are\n"
            "                          decimal, GiB/MiB (and G/M) binary\n"
            "      --resync-interval DURATION  how often the bucket is listed to measure\n"
            "                          its real size (default: 24h; 0 = every scan)\n"
            "      --resync            list the bucket now, whatever the saved state says\n"
            "      --state-dir DIR     where the bucket usage is remembered (default:\n"
            "                          $STATE_DIRECTORY, else ~/.local/state/bluemap-r2-offload)\n"
            "  -d, --daemon            keep running, scanning every --interval\n"
            "  -i, --interval DURATION time between scans in daemon mode (default: 1h)\n"
            "  -v, --verbose           log every file\n"
            "  -q, --quiet             only log warnings and errors\n"
            "  -V, --version           print version\n"
            "  -h, --help              show this help\n"
            "\n"
            "Configuration keys (file) / environment variables:\n"
            "  account_id         R2_ACCOUNT_ID         Cloudflare account ID\n"
            "  access_key_id      R2_ACCESS_KEY_ID      R2 API token access key\n"
            "  secret_access_key  R2_SECRET_ACCESS_KEY  R2 API token secret\n"
            "  bucket             R2_BUCKET             bucket name\n"
            "  endpoint           R2_ENDPOINT           override, e.g. https://<id>.eu.r2.cloudflarestorage.com\n"
            "  region             R2_REGION             signing region (default: auto)\n"
            "  prefix             R2_PREFIX             object key prefix\n"
            "  ca_bundle          R2_CA_BUNDLE          custom CA certificate bundle\n"
            "  max_bucket_size    R2_MAX_BUCKET_SIZE    same as --max-bucket-size\n"
            "  state_dir          R2_STATE_DIR          same as --state-dir\n"
            "Environment variables override the file; command-line options override both.\n"
            "\n"
            "Exit status: 0 ok, 1 some files failed, 2 usage/config error,\n"
            "             3 fatal upload error (credentials, bucket...), 4 already running.\n"
            "Reaching --max-bucket-size is not an error: the remaining tiles stay local.\n",
            MAX_JOBS);
}

int main(int argc, char **argv)
{
    log_init();

    enum {
        OPT_LOWRES = 256, OPT_ENCODING, OPT_MAX_SIZE, OPT_MAX_FILES, OPT_RETRIES,
        OPT_MAX_BUCKET, OPT_RESYNC_INTERVAL, OPT_RESYNC, OPT_STATE_DIR,
    };
    static const struct option longopts[] = {
        {"config", required_argument, NULL, 'c'},
        {"min-age", required_argument, NULL, 'a'},
        {"jobs", required_argument, NULL, 'j'},
        {"dry-run", no_argument, NULL, 'n'},
        {"prefix", required_argument, NULL, 'p'},
        {"include-lowres", no_argument, NULL, OPT_LOWRES},
        {"content-encoding", no_argument, NULL, OPT_ENCODING},
        {"max-size", required_argument, NULL, OPT_MAX_SIZE},
        {"max-files", required_argument, NULL, OPT_MAX_FILES},
        {"retries", required_argument, NULL, OPT_RETRIES},
        {"max-bucket-size", required_argument, NULL, OPT_MAX_BUCKET},
        {"resync-interval", required_argument, NULL, OPT_RESYNC_INTERVAL},
        {"resync", no_argument, NULL, OPT_RESYNC},
        {"state-dir", required_argument, NULL, OPT_STATE_DIR},
        {"daemon", no_argument, NULL, 'd'},
        {"interval", required_argument, NULL, 'i'},
        {"verbose", no_argument, NULL, 'v'},
        {"quiet", no_argument, NULL, 'q'},
        {"version", no_argument, NULL, 'V'},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0},
    };

    const char *config_path = NULL;
    const char *cli_prefix = NULL;
    const char *cli_max_bucket = NULL;
    const char *cli_state_dir = NULL;
    long jobs = 4;
    long retries = 5;
    long long interval = 3600;
    bool daemon_mode = false;
    g_opts.min_age = 24 * 3600;
    g_opts.max_size = 64ULL << 20;

    int ch;
    while ((ch = getopt_long(argc, argv, "c:a:j:np:di:vqVh", longopts, NULL)) != -1) {
        switch (ch) {
        case 'c':
            config_path = optarg;
            break;
        case 'a':
            if (parse_duration(optarg, &g_opts.min_age) != 0 || g_opts.min_age < 60) {
                log_error("invalid --min-age '%s' (minimum 60s)", optarg);
                return EXIT_USAGE;
            }
            break;
        case 'j':
            if (parse_long(optarg, 1, MAX_JOBS, &jobs) != 0) {
                log_error("invalid --jobs '%s' (1-%d)", optarg, MAX_JOBS);
                return EXIT_USAGE;
            }
            break;
        case 'n':
            g_opts.dry_run = true;
            break;
        case 'p':
            cli_prefix = optarg;
            break;
        case OPT_LOWRES:
            g_opts.include_lowres = true;
            break;
        case OPT_ENCODING:
            g_opts.content_encoding = true;
            break;
        case OPT_MAX_SIZE:
            /* Bounded by S3's 5 GiB single-PUT limit and by what read() can
             * return in one go on 32-bit systems. */
            if (parse_size(optarg, &g_opts.max_size) != 0 || g_opts.max_size > (4ULL << 30) ||
                g_opts.max_size > (unsigned long long)SSIZE_MAX) {
                log_error("invalid --max-size '%s' (maximum 4G, 2G on 32-bit systems)", optarg);
                return EXIT_USAGE;
            }
            break;
        case OPT_MAX_FILES: {
            long v;
            if (parse_long(optarg, 0, LONG_MAX, &v) != 0) {
                log_error("invalid --max-files '%s'", optarg);
                return EXIT_USAGE;
            }
            g_max_files = (unsigned long long)v;
            break;
        }
        case OPT_RETRIES:
            if (parse_long(optarg, 1, 20, &retries) != 0) {
                log_error("invalid --retries '%s' (1-20)", optarg);
                return EXIT_USAGE;
            }
            break;
        case OPT_MAX_BUCKET:
            cli_max_bucket = optarg;
            break;
        case OPT_RESYNC_INTERVAL:
            if (parse_duration(optarg, &g_resync_interval) != 0) {
                log_error("invalid --resync-interval '%s'", optarg);
                return EXIT_USAGE;
            }
            break;
        case OPT_RESYNC:
            g_force_resync = true;
            break;
        case OPT_STATE_DIR:
            cli_state_dir = optarg;
            break;
        case 'd':
            daemon_mode = true;
            break;
        case 'i':
            if (parse_duration(optarg, &interval) != 0 || interval < 60) {
                log_error("invalid --interval '%s' (minimum 60s)", optarg);
                return EXIT_USAGE;
            }
            break;
        case 'v':
            g_log_level = L_DEBUG;
            break;
        case 'q':
            g_log_level = L_WARN;
            break;
        case 'V':
            printf("bluemap-r2-offload %s\n", BR2_VERSION);
            return EXIT_OK;
        case 'h':
            usage(stdout);
            return EXIT_OK;
        default:
            usage(stderr);
            return EXIT_USAGE;
        }
    }
    if (optind != argc - 1) {
        usage(stderr);
        return EXIT_USAGE;
    }
    g_opts.retries = (int)retries;

    /* Scan root: canonical absolute path, so relative keys are stable. */
    char *root = realpath(argv[optind], NULL);
    if (root == NULL) {
        log_error("%s: %s", argv[optind], strerror(errno));
        return EXIT_USAGE;
    }
    struct stat rst;
    if (stat(root, &rst) != 0 || !S_ISDIR(rst.st_mode)) {
        log_error("%s is not a directory", root);
        free(root);
        return EXIT_USAGE;
    }
    if (strcmp(root, "/") == 0 || strlen(root) >= sizeof g_opts.root) {
        log_error("refusing to use %s as the root", root);
        free(root);
        return EXIT_USAGE;
    }
    strcpy(g_opts.root, root);
    g_opts.root_len = strlen(root);
    free(root);

    /* Configuration: file < environment < command line. */
    if (load_config_file(&g_cfg, config_path ? config_path : DEFAULT_CONFIG, config_path != NULL) != 0 ||
        load_env(&g_cfg) != 0)
        return EXIT_USAGE;
    if (cli_prefix != NULL) {
        const struct cfg_key *k = find_key("prefix");
        if (set_value(&g_cfg, k, cli_prefix, "--prefix") != 0)
            return EXIT_USAGE;
    }
    if (cli_state_dir != NULL) {
        const struct cfg_key *k = find_key("state_dir");
        if (set_value(&g_cfg, k, cli_state_dir, "--state-dir") != 0)
            return EXIT_USAGE;
    }
    if (finalize_config(&g_cfg, !g_opts.dry_run) != 0)
        return EXIT_USAGE;
    strcpy(g_opts.prefix, g_cfg.prefix);

    const char *mbs = cli_max_bucket ? cli_max_bucket
                      : g_cfg.max_bucket_size[0] ? g_cfg.max_bucket_size
                                                 : DEFAULT_MAX_BUCKET_SIZE;
    if (parse_size(mbs, &g_quota_limit) != 0) {
        log_error("invalid bucket size limit '%s' (e.g. 9.5GB, 8GiB, 0 for none)", mbs);
        return EXIT_USAGE;
    }

    /* Refuse to run twice on the same tree. The lock lives as long as the
     * process (released by the kernel even on a crash). */
    int lockfd = open(g_opts.root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (lockfd < 0 || flock(lockfd, LOCK_EX | LOCK_NB) != 0) {
        if (errno == EWOULDBLOCK) {
            log_error("another bluemap-r2-offload is already working on %s", g_opts.root);
            return EXIT_LOCKED;
        }
        log_error("cannot lock %s: %s", g_opts.root, strerror(errno));
        return EXIT_USAGE;
    }

    /* One process at a time per bucket, so that two writers never spend the
     * same remaining space. Held, like the root lock, until exit. */
    int quota_lockfd = -1;
    if (!g_opts.dry_run && g_quota_limit > 0) {
        char dir[PATH_MAX - 128]; /* room for "/usage-<bucket>.state" */
        if (quota_state_dir(g_cfg.state_dir[0] ? g_cfg.state_dir : NULL, dir, sizeof dir) != 0)
            return EXIT_USAGE;
        quota_lockfd = quota_lock(dir, g_cfg.s3.bucket);
        if (quota_lockfd == -2) {
            log_error("another bluemap-r2-offload is already uploading to bucket %s", g_cfg.s3.bucket);
            return EXIT_LOCKED;
        }
        if (quota_lockfd < 0)
            return EXIT_USAGE;
        if (snprintf(g_state_path, sizeof g_state_path, "%s/usage-%.63s.state", dir, g_cfg.s3.bucket) >=
            (int)sizeof g_state_path) {
            log_error("state directory path is too long");
            return EXIT_USAGE;
        }
    }

    /* Uploading tiles that can then not be deleted would re-upload (and
     * pay for) the same files on every run. */
    struct statvfs vfs;
    if (!g_opts.dry_run && statvfs(g_opts.root, &vfs) == 0 && (vfs.f_flag & ST_RDONLY)) {
        log_error("%s is on a read-only file system; tiles could be uploaded but never deleted",
                  g_opts.root);
        return EXIT_USAGE;
    }
    if (g_opts.include_lowres)
        log_warn("--include-lowres: BlueMap reads lowres tiles back when it updates them. If it "
                 "re-renders an area whose lowres tile was offloaded, it starts from an empty tile "
                 "and the incomplete result will later overwrite the good copy in R2.");

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    sa.sa_handler = SIG_IGN;
    sigaction(SIGPIPE, &sa, NULL);

    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
        log_error("curl_global_init failed");
        return EXIT_FATAL;
    }

    if (!g_opts.dry_run)
        log_info("offloading tiles older than %llds to %s/%s/%s", g_opts.min_age, g_cfg.s3.endpoint,
                 g_cfg.s3.bucket, g_opts.prefix);
    else if (g_quota_limit > 0)
        log_info("dry run: the bucket size limit is not checked");

    int rc;
    unsigned long generation = 0;
    for (;;) {
        rc = run_cycle((int)jobs, ++generation);
        if (!daemon_mode || stop_requested())
            break;
        log_info("next scan in %llds", interval);
        sleep_interruptible(interval);
        if (stop_requested())
            break;
    }

    /* Files skipped because of a requested shutdown are not counted as
     * failures, so a clean stop exits with 0 unless something else failed. */
    int sig = atomic_load(&g_signal);
    if (sig != 0)
        log_info("stopped by signal %d", sig);

    curl_global_cleanup();
    explicit_bzero(&g_cfg, sizeof g_cfg);
    if (quota_lockfd >= 0)
        close(quota_lockfd);
    close(lockfd);
    return rc;
}
