/* SPDX-License-Identifier: MIT */
#ifndef BR2_UTIL_H
#define BR2_UTIL_H

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>

#ifndef BR2_VERSION
#define BR2_VERSION "dev"
#endif

enum log_level { L_ERROR = 0, L_WARN = 1, L_INFO = 2, L_DEBUG = 3 };

extern int g_log_level;

void log_init(void);
void log_msg(int level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

#define log_error(...) log_msg(L_ERROR, __VA_ARGS__)
#define log_warn(...)  log_msg(L_WARN, __VA_ARGS__)
#define log_info(...)  log_msg(L_INFO, __VA_ARGS__)
#define log_debug(...) log_msg(L_DEBUG, __VA_ARGS__)

/* Growable string buffer. On allocation failure `oom` is set and further
 * appends are ignored, so callers only need to check once at the end. */
struct sbuf {
    char *p;
    size_t len;
    size_t cap;
    bool oom;
};

void sbuf_append(struct sbuf *b, const char *s, size_t n);
void sbuf_appendf(struct sbuf *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void sbuf_free(struct sbuf *b);

/* Lowercase hex encoding; `out` must hold 2*n+1 bytes. */
void hex_encode(const unsigned char *in, size_t n, char *out);

/* Standard base64 with padding. Returns 0, or -1 if `out` is too small. */
int base64_encode(const unsigned char *in, size_t n, char *out, size_t outsz);

/* URI-encode `s` following the AWS SigV4 rules (every byte except
 * A-Z a-z 0-9 - _ . ~ is percent-encoded; '/' is kept when !encode_slash).
 * Returns 0, or -1 if `out` is too small. */
int uri_encode(const char *s, bool encode_slash, char *out, size_t outsz);

/* Parses "90", "90s", "15m", "24h", "2d". A bare number means hours.
 * Returns 0 on success, -1 on malformed or overflowing input. */
int parse_duration(const char *s, long long *seconds);

/* Parses sizes like "1048576", "64M", "9.5GB", "2GiB". k/K/M/G/T and
 * KiB/MiB/GiB/TiB are binary (1024^n); kB/KB/MB/GB/TB are decimal (1000^n).
 * Up to 9 fractional digits are accepted with a unit, after '.' or ','.
 * Returns 0 or -1. */
int parse_size(const char *s, unsigned long long *bytes);

/* Parses a decimal integer in [min, max]. Returns 0 or -1. */
int parse_long(const char *s, long min, long max, long *out);

/* Process-wide cancellation flag. Lock-free atomic, so it may be set from a
 * signal handler as well as from worker threads. */
void request_stop(void);
bool stop_requested(void);

/* Aborts only the current scan (e.g. the endpoint is unreachable); in daemon
 * mode the next scan still runs. cycle_should_stop() covers both flags. */
void request_cycle_abort(void);
void clear_cycle_abort(void);
bool cycle_should_stop(void);

/* Sleep up to `seconds`, returning early once cycle_should_stop(). */
void sleep_interruptible(long long seconds);

#endif
