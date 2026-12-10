/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "util.h"

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

int g_log_level = L_INFO;

static bool g_log_journal = false;
static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;
static atomic_int g_stop = 0;
static atomic_int g_cycle_abort = 0;

_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "atomic_int must be lock-free to be signal-safe");

void request_stop(void) { atomic_store(&g_stop, 1); }
bool stop_requested(void) { return atomic_load(&g_stop) != 0; }
void request_cycle_abort(void) { atomic_store(&g_cycle_abort, 1); }
void clear_cycle_abort(void) { atomic_store(&g_cycle_abort, 0); }
bool cycle_should_stop(void) { return stop_requested() || atomic_load(&g_cycle_abort) != 0; }

void log_init(void)
{
    /* Under systemd, journald timestamps every line itself and understands
     * "<N>" syslog priority prefixes. JOURNAL_STREAM is inherited by child
     * processes, so only trust it when stderr really is that stream. */
    const char *js = getenv("JOURNAL_STREAM");
    unsigned long long dev, ino;
    struct stat st;
    g_log_journal = js != NULL && sscanf(js, "%llu:%llu", &dev, &ino) == 2 &&
                    fstat(STDERR_FILENO, &st) == 0 && (unsigned long long)st.st_dev == dev &&
                    (unsigned long long)st.st_ino == ino;
}

void log_msg(int level, const char *fmt, ...)
{
    static const char *const names[] = {"ERROR", "WARN", "INFO", "DEBUG"};
    static const int syslog_prio[] = {3, 4, 6, 7};

    if (level > g_log_level)
        return;
    if (level < L_ERROR)
        level = L_ERROR;
    if (level > L_DEBUG)
        level = L_DEBUG;

    char msg[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);

    /* File names may contain control characters; never let them forge
     * extra log lines or terminal escape sequences. */
    for (unsigned char *p = (unsigned char *)msg; *p; p++)
        if (*p < 0x20 || *p == 0x7f)
            *p = '?';

    int saved_errno = errno;
    pthread_mutex_lock(&g_log_lock);
    if (g_log_journal) {
        fprintf(stderr, "<%d>%s\n", syslog_prio[level], msg);
    } else {
        char ts[32];
        time_t now = time(NULL);
        struct tm tm;
        if (localtime_r(&now, &tm) == NULL || strftime(ts, sizeof ts, "%Y-%m-%d %H:%M:%S", &tm) == 0)
            strcpy(ts, "(unknown time)");
        fprintf(stderr, "%s %-5s %s\n", ts, names[level], msg);
    }
    fflush(stderr);
    pthread_mutex_unlock(&g_log_lock);
    errno = saved_errno;
}

static bool sbuf_reserve(struct sbuf *b, size_t extra)
{
    if (b->oom)
        return false;
    if (extra > SIZE_MAX - b->len - 1) {
        b->oom = true;
        return false;
    }
    size_t need = b->len + extra + 1;
    if (need <= b->cap)
        return true;
    size_t cap = b->cap ? b->cap : 256;
    while (cap < need) {
        if (cap > SIZE_MAX / 2) {
            cap = need;
            break;
        }
        cap *= 2;
    }
    char *p = realloc(b->p, cap);
    if (p == NULL) {
        b->oom = true;
        return false;
    }
    b->p = p;
    b->cap = cap;
    return true;
}

void sbuf_append(struct sbuf *b, const char *s, size_t n)
{
    if (!sbuf_reserve(b, n))
        return;
    memcpy(b->p + b->len, s, n);
    b->len += n;
    b->p[b->len] = '\0';
}

void sbuf_appendf(struct sbuf *b, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0) {
        b->oom = true;
        return;
    }
    if (!sbuf_reserve(b, (size_t)n))
        return;
    va_start(ap, fmt);
    vsnprintf(b->p + b->len, (size_t)n + 1, fmt, ap);
    va_end(ap);
    b->len += (size_t)n;
}

void sbuf_free(struct sbuf *b)
{
    if (b->p != NULL) {
        explicit_bzero(b->p, b->cap);
        free(b->p);
    }
    b->p = NULL;
    b->len = b->cap = 0;
    b->oom = false;
}

void hex_encode(const unsigned char *in, size_t n, char *out)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = digits[in[i] >> 4];
        out[2 * i + 1] = digits[in[i] & 0x0f];
    }
    out[2 * n] = '\0';
}

int base64_encode(const unsigned char *in, size_t n, char *out, size_t outsz)
{
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (n > (SIZE_MAX - 1) / 4 * 3 - 3)
        return -1;
    size_t need = (n + 2) / 3 * 4 + 1;
    if (outsz < need)
        return -1;
    size_t o = 0, i = 0;
    for (; i + 2 < n; i += 3) {
        unsigned v = (unsigned)in[i] << 16 | (unsigned)in[i + 1] << 8 | in[i + 2];
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = tbl[(v >> 6) & 63];
        out[o++] = tbl[v & 63];
    }
    if (i < n) {
        unsigned v = (unsigned)in[i] << 16;
        if (i + 1 < n)
            v |= (unsigned)in[i + 1] << 8;
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = (i + 1 < n) ? tbl[(v >> 6) & 63] : '=';
        out[o++] = '=';
    }
    out[o] = '\0';
    return 0;
}

static bool is_unreserved(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           c == '-' || c == '_' || c == '.' || c == '~';
}

int uri_encode(const char *s, bool encode_slash, char *out, size_t outsz)
{
    static const char digits[] = "0123456789ABCDEF";
    size_t o = 0;
    if (outsz == 0)
        return -1;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (is_unreserved(*p) || (*p == '/' && !encode_slash)) {
            if (o + 1 >= outsz)
                return -1;
            out[o++] = (char)*p;
        } else {
            if (o + 3 >= outsz)
                return -1;
            out[o++] = '%';
            out[o++] = digits[*p >> 4];
            out[o++] = digits[*p & 0x0f];
        }
    }
    out[o] = '\0';
    return 0;
}

int parse_duration(const char *s, long long *seconds)
{
    if (s == NULL || *s < '0' || *s > '9')
        return -1;
    errno = 0;
    char *end;
    long long v = strtoll(s, &end, 10);
    if (errno != 0 || end == s || v < 0)
        return -1;
    long long mult;
    if (*end == '\0' || strcmp(end, "h") == 0)
        mult = 3600;
    else if (strcmp(end, "s") == 0)
        mult = 1;
    else if (strcmp(end, "m") == 0)
        mult = 60;
    else if (strcmp(end, "d") == 0)
        mult = 86400;
    else
        return -1;
    if (v > LLONG_MAX / mult)
        return -1;
    *seconds = v * mult;
    return 0;
}

int parse_size(const char *s, unsigned long long *bytes)
{
    static const struct {
        const char *suffix;
        unsigned long long mult;
    } units[] = {
        {"", 1ULL},
        {"B", 1ULL},
        {"k", 1ULL << 10}, {"K", 1ULL << 10}, {"KiB", 1ULL << 10},
        {"M", 1ULL << 20}, {"MiB", 1ULL << 20},
        {"G", 1ULL << 30}, {"GiB", 1ULL << 30},
        {"T", 1ULL << 40}, {"TiB", 1ULL << 40},
        {"kB", 1000ULL}, {"KB", 1000ULL},
        {"MB", 1000000ULL},
        {"GB", 1000000000ULL},
        {"TB", 1000000000000ULL},
    };

    if (s == NULL || *s < '0' || *s > '9')
        return -1;

    /* Integer part. */
    unsigned long long ip = 0;
    const char *p = s;
    for (; *p >= '0' && *p <= '9'; p++) {
        if (ip > (ULLONG_MAX - 9) / 10)
            return -1;
        ip = ip * 10 + (unsigned long long)(*p - '0');
    }

    /* Optional fraction, up to 9 digits ("9.5GB", or "9,5GB"). */
    unsigned long long frac = 0, scale = 1;
    if (*p == '.' || *p == ',') {
        p++;
        if (*p < '0' || *p > '9')
            return -1;
        for (; *p >= '0' && *p <= '9'; p++) {
            if (scale >= 1000000000ULL)
                return -1;
            frac = frac * 10 + (unsigned long long)(*p - '0');
            scale *= 10;
        }
    }

    for (size_t i = 0; i < sizeof units / sizeof units[0]; i++) {
        if (strcmp(p, units[i].suffix) != 0)
            continue;
        unsigned long long mult = units[i].mult;
        if (scale > 1 && mult == 1)
            return -1; /* fractions of a byte */
        if (ip > ULLONG_MAX / mult)
            return -1;
        unsigned long long v = ip * mult;
        /* frac / scale < 1, so this cannot exceed mult; split to avoid overflow. */
        unsigned long long fv = (mult / scale) * frac + (mult % scale) * frac / scale;
        if (v > ULLONG_MAX - fv)
            return -1;
        *bytes = v + fv;
        return 0;
    }
    return -1;
}

int parse_long(const char *s, long min, long max, long *out)
{
    if (s == NULL || *s == '\0')
        return -1;
    errno = 0;
    char *end;
    long v = strtol(s, &end, 10);
    if (errno != 0 || *end != '\0' || v < min || v > max)
        return -1;
    *out = v;
    return 0;
}

void sleep_interruptible(long long seconds)
{
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    while (!cycle_should_stop()) {
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (now.tv_sec - start.tv_sec >= seconds)
            break;
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 200 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
}
