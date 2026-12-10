/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "s3.h"
#include "util.h"

#include <curl/curl.h>
#include <errno.h>
#include <limits.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAX_SIGNED_HEADERS 16
#define MAX_KEY_LEN 1024 /* S3/R2 object key limit, in bytes */

/* ------------------------------------------------------------------------ */
/* Endpoint parsing                                                         */
/* ------------------------------------------------------------------------ */

int s3_parse_endpoint(struct s3_config *cfg, const char *url, char *err, size_t errsz)
{
    const char *rest;
    const char *scheme;
    const char *default_port;
    if (strncmp(url, "https://", 8) == 0) {
        scheme = "https";
        default_port = "443";
        rest = url + 8;
    } else if (strncmp(url, "http://", 7) == 0) {
        scheme = "http";
        default_port = "80";
        rest = url + 7;
    } else {
        snprintf(err, errsz, "endpoint must start with https:// (got '%s')", url);
        return -1;
    }

    size_t len = strlen(rest);
    if (len > 0 && rest[len - 1] == '/')
        len--;
    if (len == 0 || len >= 256) {
        snprintf(err, errsz, "invalid endpoint host in '%s'", url);
        return -1;
    }

    char hostport[256];
    memcpy(hostport, rest, len);
    hostport[len] = '\0';

    /* Split host and port, allowing bracketed IPv6 literals. */
    char *port = NULL;
    char *host = hostport;
    if (hostport[0] == '[') {
        char *close = strchr(hostport, ']');
        if (close == NULL || (close[1] != '\0' && close[1] != ':')) {
            snprintf(err, errsz, "invalid IPv6 endpoint '%s'", url);
            return -1;
        }
        for (char *p = hostport + 1; p < close; p++)
            if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f') || (*p >= 'A' && *p <= 'F') ||
                  *p == ':' || *p == '.')) {
                snprintf(err, errsz, "invalid IPv6 endpoint '%s'", url);
                return -1;
            }
        if (close[1] == ':') {
            close[1] = '\0';
            port = close + 2;
        }
    } else {
        char *colon = strchr(hostport, ':');
        if (colon != NULL) {
            *colon = '\0';
            port = colon + 1;
        }
        if (*host == '\0') {
            snprintf(err, errsz, "invalid endpoint host in '%s'", url);
            return -1;
        }
        for (char *p = host; *p; p++)
            if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
                  *p == '.' || *p == '-')) {
                snprintf(err, errsz, "endpoint must be scheme://host[:port] without a path (got '%s')", url);
                return -1;
            }
    }

    if (port != NULL) {
        long p;
        if (parse_long(port, 1, 65535, &p) != 0) {
            snprintf(err, errsz, "invalid port in endpoint '%s'", url);
            return -1;
        }
        /* curl omits a default port from the Host header; mirror that so the
         * signed Host value always matches what is sent. */
        if (strcmp(port, default_port) == 0)
            port = NULL;
    }

    if (port != NULL)
        snprintf(cfg->host, sizeof cfg->host, "%s:%s", host, port);
    else
        snprintf(cfg->host, sizeof cfg->host, "%s", host);
    snprintf(cfg->endpoint, sizeof cfg->endpoint, "%s://%s", scheme, cfg->host);
    return 0;
}

/* ------------------------------------------------------------------------ */
/* AWS Signature Version 4                                                  */
/* ------------------------------------------------------------------------ */

static int sha256_hex(const void *data, size_t len, char out[65])
{
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdlen = 0;
    if (!EVP_Digest(data, len, md, &mdlen, EVP_sha256(), NULL) || mdlen != 32)
        return -1;
    hex_encode(md, 32, out);
    return 0;
}

static int hmac_sha256(const void *key, size_t keylen, const void *msg, size_t msglen,
                       unsigned char out[32])
{
    unsigned int len = 0;
    if (HMAC(EVP_sha256(), key, (int)keylen, msg, msglen, out, &len) == NULL || len != 32)
        return -1;
    return 0;
}

static int cmp_header(const void *a, const void *b)
{
    const struct sigv4_header *const *x = a;
    const struct sigv4_header *const *y = b;
    return strcmp((*x)->name, (*y)->name);
}

static bool valid_header_name(const char *s)
{
    if (*s == '\0')
        return false;
    for (; *s; s++)
        if (!((*s >= 'a' && *s <= 'z') || (*s >= '0' && *s <= '9') || *s == '-'))
            return false;
    return true;
}

static bool has_ctl(const char *s)
{
    for (; *s; s++)
        if ((unsigned char)*s < 0x20 || *s == 0x7f)
            return true;
    return false;
}

int sigv4_authorization(const char *method, const char *canonical_uri, const char *canonical_query,
                        const struct sigv4_header *headers, size_t nheaders,
                        const char *payload_sha256_hex, const char *amz_date,
                        const char *region, const char *service,
                        const char *access_key, const char *secret_key,
                        char *out, size_t outsz)
{
    if (nheaders == 0 || nheaders > MAX_SIGNED_HEADERS || strlen(amz_date) != 16 ||
        amz_date[8] != 'T' || amz_date[15] != 'Z' || strlen(payload_sha256_hex) == 0)
        return -1;

    const struct sigv4_header *sorted[MAX_SIGNED_HEADERS];
    for (size_t i = 0; i < nheaders; i++) {
        if (!valid_header_name(headers[i].name) || has_ctl(headers[i].value))
            return -1;
        sorted[i] = &headers[i];
    }
    qsort(sorted, nheaders, sizeof sorted[0], cmp_header);
    for (size_t i = 1; i < nheaders; i++)
        if (strcmp(sorted[i - 1]->name, sorted[i]->name) == 0)
            return -1; /* duplicates would need value merging; we never send them */

    int rc = -1;
    struct sbuf creq = {0}, signed_headers = {0}, sts = {0};
    unsigned char k1[32], k2[32], k3[32], k4[32], sig[32];
    char date[9], scope[256], creq_hash[65], sig_hex[65];

    memcpy(date, amz_date, 8);
    date[8] = '\0';

    /* Canonical request. */
    sbuf_appendf(&creq, "%s\n%s\n%s\n", method, canonical_uri, canonical_query ? canonical_query : "");
    for (size_t i = 0; i < nheaders; i++) {
        /* Trim leading/trailing spaces and collapse internal runs. */
        const char *v = sorted[i]->value;
        sbuf_appendf(&creq, "%s:", sorted[i]->name);
        while (*v == ' ' || *v == '\t')
            v++;
        bool pending_space = false;
        for (; *v; v++) {
            if (*v == ' ' || *v == '\t') {
                pending_space = true;
                continue;
            }
            if (pending_space)
                sbuf_append(&creq, " ", 1);
            pending_space = false;
            sbuf_append(&creq, v, 1);
        }
        sbuf_append(&creq, "\n", 1);
        if (i > 0)
            sbuf_append(&signed_headers, ";", 1);
        sbuf_appendf(&signed_headers, "%s", sorted[i]->name);
    }
    sbuf_appendf(&creq, "\n%s\n%s", signed_headers.p, payload_sha256_hex);
    if (creq.oom || signed_headers.oom)
        goto out;

    if (snprintf(scope, sizeof scope, "%s/%s/%s/aws4_request", date, region, service) >= (int)sizeof scope)
        goto out;
    if (sha256_hex(creq.p, creq.len, creq_hash) != 0)
        goto out;

    sbuf_appendf(&sts, "AWS4-HMAC-SHA256\n%s\n%s\n%s", amz_date, scope, creq_hash);
    if (sts.oom)
        goto out;

    /* Signing key derivation. */
    char ksecret[4 + 256 + 1];
    if (snprintf(ksecret, sizeof ksecret, "AWS4%s", secret_key) >= (int)sizeof ksecret)
        goto out_wipe;
    if (hmac_sha256(ksecret, strlen(ksecret), date, strlen(date), k1) != 0 ||
        hmac_sha256(k1, 32, region, strlen(region), k2) != 0 ||
        hmac_sha256(k2, 32, service, strlen(service), k3) != 0 ||
        hmac_sha256(k3, 32, "aws4_request", 12, k4) != 0 ||
        hmac_sha256(k4, 32, sts.p, sts.len, sig) != 0)
        goto out_wipe;
    hex_encode(sig, 32, sig_hex);

    int n = snprintf(out, outsz, "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
                     access_key, scope, signed_headers.p, sig_hex);
    if (n > 0 && (size_t)n < outsz)
        rc = 0;

out_wipe:
    explicit_bzero(ksecret, sizeof ksecret);
    explicit_bzero(k1, sizeof k1);
    explicit_bzero(k2, sizeof k2);
    explicit_bzero(k3, sizeof k3);
    explicit_bzero(k4, sizeof k4);
out:
    sbuf_free(&creq);
    sbuf_free(&signed_headers);
    sbuf_free(&sts);
    return rc;
}

/* ------------------------------------------------------------------------ */
/* HTTP client                                                              */
/* ------------------------------------------------------------------------ */

struct s3_client {
    CURL *curl;
    const struct s3_config *cfg;
};

struct upload_src {
    const unsigned char *data;
    size_t len;
    size_t off;
};

/* Response body, kept up to `limit` bytes; `overflow` is set beyond that. */
struct resp_body {
    struct sbuf sb;
    size_t limit;
    bool overflow;
};

static size_t read_cb(char *buf, size_t size, size_t nitems, void *ud)
{
    struct upload_src *s = ud;
    size_t want = size * nitems;
    size_t left = s->len - s->off;
    size_t n = want < left ? want : left;
    memcpy(buf, s->data + s->off, n);
    s->off += n;
    return n;
}

static int seek_cb(void *ud, curl_off_t offset, int origin)
{
    struct upload_src *s = ud;
    if (origin != SEEK_SET || offset < 0 || (unsigned long long)offset > s->len)
        return CURL_SEEKFUNC_CANTSEEK;
    s->off = (size_t)offset;
    return CURL_SEEKFUNC_OK;
}

static size_t write_cb(char *ptr, size_t size, size_t nmemb, void *ud)
{
    struct resp_body *r = ud;
    size_t n = size * nmemb;
    size_t room = r->limit > r->sb.len ? r->limit - r->sb.len : 0;
    size_t take = n < room ? n : room;
    if (take < n)
        r->overflow = true;
    if (take > 0)
        sbuf_append(&r->sb, ptr, take);
    return n; /* swallow the rest */
}

/* Lets a shutdown interrupt a transfer instead of waiting for it. */
static int xferinfo_cb(void *ud, curl_off_t dltotal, curl_off_t dlnow, curl_off_t ultotal, curl_off_t ulnow)
{
    (void)ud;
    (void)dltotal;
    (void)dlnow;
    (void)ultotal;
    (void)ulnow;
    return cycle_should_stop() ? 1 : 0;
}

/* Extracts the text of <tag>...</tag> from an S3 XML error body. */
static void xml_field(const char *body, const char *tag, char *out, size_t outsz)
{
    char open[64], close[64];
    out[0] = '\0';
    snprintf(open, sizeof open, "<%s>", tag);
    snprintf(close, sizeof close, "</%s>", tag);
    const char *a = strstr(body, open);
    if (a == NULL)
        return;
    a += strlen(open);
    const char *b = strstr(a, close);
    if (b == NULL)
        return;
    size_t n = (size_t)(b - a);
    if (n >= outsz)
        n = outsz - 1;
    memcpy(out, a, n);
    out[n] = '\0';
}

s3_client *s3_client_new(const struct s3_config *cfg)
{
    s3_client *c = calloc(1, sizeof *c);
    if (c == NULL)
        return NULL;
    c->curl = curl_easy_init();
    if (c->curl == NULL) {
        free(c);
        return NULL;
    }
    c->cfg = cfg;
    return c;
}

void s3_client_free(s3_client *c)
{
    if (c == NULL)
        return;
    curl_easy_cleanup(c->curl);
    free(c);
}

static struct curl_slist *add_header(struct curl_slist *list, bool *ok, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));

static struct curl_slist *add_header(struct curl_slist *list, bool *ok, const char *fmt, ...)
{
    char line[2048];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof line, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof line) {
        *ok = false;
        return list;
    }
    struct curl_slist *l = curl_slist_append(list, line);
    if (l == NULL) {
        *ok = false;
        return list;
    }
    return l;
}

static void format_amz_date(char out[17])
{
    time_t now = time(NULL);
    struct tm tm;
    if (gmtime_r(&now, &tm) == NULL || strftime(out, 17, "%Y%m%dT%H%M%SZ", &tm) != 16)
        out[0] = '\0';
}

/* Sends one signed request. `path` must already be URI-encoded and `query`
 * must be a canonical query string (sorted, encoded) or "". When `upload`
 * is true, `data` is sent as the body of a PUT. `extra` are additional
 * signed headers. The response body is stored in `resp` (up to resp_limit
 * bytes). Returns the classified outcome; `err` describes failures. */
static enum s3_result s3_request(s3_client *c, const char *method, const char *path, const char *query,
                                 bool upload, const unsigned char *data, size_t len,
                                 const struct sigv4_header *extra, size_t nextra,
                                 struct resp_body *resp, char *err, size_t errsz)
{
    const struct s3_config *cfg = c->cfg;
    err[0] = '\0';

    char payload_hash[65];
    if (sha256_hex(upload ? (const void *)data : (const void *)"", upload ? len : 0, payload_hash) != 0) {
        snprintf(err, errsz, "failed to hash payload");
        return S3_FAILED;
    }

    char amz_date[17];
    format_amz_date(amz_date);
    if (amz_date[0] == '\0') {
        snprintf(err, errsz, "clock error");
        return S3_RETRYABLE;
    }

    struct sigv4_header hdrs[MAX_SIGNED_HEADERS];
    size_t nh = 0;
    if (nextra > MAX_SIGNED_HEADERS - 3) {
        snprintf(err, errsz, "too many headers");
        return S3_FAILED;
    }
    for (size_t i = 0; i < nextra; i++)
        hdrs[nh++] = extra[i];
    hdrs[nh++] = (struct sigv4_header){"host", cfg->host};
    hdrs[nh++] = (struct sigv4_header){"x-amz-content-sha256", payload_hash};
    hdrs[nh++] = (struct sigv4_header){"x-amz-date", amz_date};

    char auth[1024];
    if (sigv4_authorization(method, path, query, hdrs, nh, payload_hash, amz_date, cfg->region, "s3",
                            cfg->access_key, cfg->secret_key, auth, sizeof auth) != 0) {
        snprintf(err, errsz, "failed to sign request");
        return S3_FAILED;
    }

    struct sbuf url = {0};
    sbuf_appendf(&url, "%s%s%s%s", cfg->endpoint, path, query[0] ? "?" : "", query);

    bool ok = !url.oom;
    struct curl_slist *list = NULL;
    for (size_t i = 0; i < nh; i++)
        list = add_header(list, &ok, "%s: %s", hdrs[i].name, hdrs[i].value);
    list = add_header(list, &ok, "Authorization: %s", auth);
    list = add_header(list, &ok, "Expect:"); /* no 100-continue round trip */
    explicit_bzero(auth, sizeof auth);
    if (!ok) {
        curl_slist_free_all(list);
        sbuf_free(&url);
        snprintf(err, errsz, "out of memory building request");
        return S3_RETRYABLE;
    }

    struct upload_src src = {.data = data, .len = len, .off = 0};
    char curl_err[CURL_ERROR_SIZE] = "";

    CURL *h = c->curl;
    curl_easy_reset(h); /* keeps the connection cache */
    curl_easy_setopt(h, CURLOPT_URL, url.p);
    curl_easy_setopt(h, CURLOPT_PATH_AS_IS, 1L);
    if (upload) {
        curl_easy_setopt(h, CURLOPT_UPLOAD, 1L);
        curl_easy_setopt(h, CURLOPT_INFILESIZE_LARGE, (curl_off_t)len);
        curl_easy_setopt(h, CURLOPT_READFUNCTION, read_cb);
        curl_easy_setopt(h, CURLOPT_READDATA, &src);
        curl_easy_setopt(h, CURLOPT_SEEKFUNCTION, seek_cb);
        curl_easy_setopt(h, CURLOPT_SEEKDATA, &src);
    } else {
        curl_easy_setopt(h, CURLOPT_HTTPGET, 1L);
    }
    curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(h, CURLOPT_WRITEDATA, resp);
    curl_easy_setopt(h, CURLOPT_HTTPHEADER, list);
    curl_easy_setopt(h, CURLOPT_ERRORBUFFER, curl_err);
    curl_easy_setopt(h, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(h, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(h, CURLOPT_CONNECTTIMEOUT, 20L);
    /* No overall timeout (it would cut legitimately slow large uploads);
     * a transfer, including the wait for the response, that stays below
     * 512 B/s for 60 s is considered stalled. */
    curl_easy_setopt(h, CURLOPT_LOW_SPEED_LIMIT, 512L);
    curl_easy_setopt(h, CURLOPT_LOW_SPEED_TIME, 60L);
    curl_easy_setopt(h, CURLOPT_NOPROGRESS, 0L);
    curl_easy_setopt(h, CURLOPT_XFERINFOFUNCTION, xferinfo_cb);
    curl_easy_setopt(h, CURLOPT_USERAGENT, "bluemap-r2-offload/" BR2_VERSION);
#if LIBCURL_VERSION_NUM >= 0x075500
    curl_easy_setopt(h, CURLOPT_PROTOCOLS_STR, "http,https");
#else
    curl_easy_setopt(h, CURLOPT_PROTOCOLS, (long)(CURLPROTO_HTTP | CURLPROTO_HTTPS));
#endif
    if (cfg->ca_bundle[0] != '\0')
        curl_easy_setopt(h, CURLOPT_CAINFO, cfg->ca_bundle);

    CURLcode cc = curl_easy_perform(h);
    long status = 0;
    curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &status);

    /* Drop our pointers into stack memory before returning. */
    curl_easy_setopt(h, CURLOPT_HTTPHEADER, NULL);
    curl_easy_setopt(h, CURLOPT_ERRORBUFFER, NULL);
    curl_easy_setopt(h, CURLOPT_WRITEDATA, NULL);
    curl_slist_free_all(list);
    sbuf_free(&url);

    if (cc != CURLE_OK) {
        snprintf(err, errsz, "%s%s%s", curl_easy_strerror(cc), curl_err[0] ? ": " : "", curl_err);
        /* Bad CA bundle, unsupported protocol... retrying will not help. */
        if (cc == CURLE_UNSUPPORTED_PROTOCOL || cc == CURLE_URL_MALFORMAT ||
            cc == CURLE_SSL_CACERT_BADFILE)
            return S3_FATAL;
        return S3_RETRYABLE;
    }
    if (resp->sb.oom) {
        snprintf(err, errsz, "out of memory reading the response");
        return S3_RETRYABLE;
    }

    if (status == 200)
        return S3_OK;

    const char *body = resp->sb.p ? resp->sb.p : "";
    char code[128], message[256];
    xml_field(body, "Code", code, sizeof code);
    xml_field(body, "Message", message, sizeof message);
    snprintf(err, errsz, "HTTP %ld%s%s%s%s", status, code[0] ? " " : "", code,
             message[0] ? ": " : "", message);

    if (status == 408 || status == 429 || status >= 500)
        return S3_RETRYABLE;
    if (status >= 300 && status < 400)
        return S3_FATAL; /* redirect: wrong endpoint or region */
    if (status == 400 && (strcmp(code, "BadDigest") == 0 || strcmp(code, "XAmzContentSHA256Mismatch") == 0 ||
                          strcmp(code, "RequestTimeout") == 0 || strcmp(code, "IncompleteBody") == 0))
        return S3_RETRYABLE; /* body corrupted or cut in transit */
    if (status == 401 || status == 403 || (status == 404 && strcmp(code, "NoSuchKey") != 0) ||
        strcmp(code, "InvalidAccessKeyId") == 0 || strcmp(code, "SignatureDoesNotMatch") == 0 ||
        strcmp(code, "RequestTimeTooSkewed") == 0 || strcmp(code, "NoSuchBucket") == 0)
        return S3_FATAL;
    return S3_FAILED;
}

enum s3_result s3_put_object(s3_client *c, const char *key,
                             const unsigned char *data, size_t len,
                             const char *content_type, const char *content_encoding,
                             char *err, size_t errsz)
{
    const struct s3_config *cfg = c->cfg;
    err[0] = '\0';

    if (key[0] == '\0' || strlen(key) > MAX_KEY_LEN) {
        snprintf(err, errsz, "invalid object key length");
        return S3_FAILED;
    }

    unsigned char md5[EVP_MAX_MD_SIZE];
    unsigned int md5len = 0;
    char md5_b64[32];
    if (!EVP_Digest(data, len, md5, &md5len, EVP_md5(), NULL) || md5len != 16 ||
        base64_encode(md5, 16, md5_b64, sizeof md5_b64) != 0) {
        snprintf(err, errsz, "failed to hash payload");
        return S3_FAILED;
    }

    /* Path-style URL: /<bucket>/<key>, key URI-encoded (slashes kept). */
    char enc_key[MAX_KEY_LEN * 3 + 1];
    char path[sizeof enc_key + 80];
    if (uri_encode(key, false, enc_key, sizeof enc_key) != 0) {
        snprintf(err, errsz, "object key too long");
        return S3_FAILED;
    }
    snprintf(path, sizeof path, "/%s/%s", cfg->bucket, enc_key);

    struct sigv4_header extra[3];
    size_t ne = 0;
    if (content_encoding != NULL)
        extra[ne++] = (struct sigv4_header){"content-encoding", content_encoding};
    extra[ne++] = (struct sigv4_header){"content-md5", md5_b64};
    extra[ne++] = (struct sigv4_header){"content-type", content_type};

    struct resp_body resp = {.limit = 4096};
    enum s3_result r = s3_request(c, "PUT", path, "", true, data, len, extra, ne, &resp, err, errsz);
    sbuf_free(&resp.sb);
    return r;
}

/* Decodes the five predefined XML entities in place. Returns -1 on any
 * other entity. */
static int xml_unescape(char *s)
{
    static const struct {
        const char *ent;
        char c;
    } ents[] = {{"&amp;", '&'}, {"&lt;", '<'}, {"&gt;", '>'}, {"&quot;", '"'}, {"&apos;", '\''}};
    char *w = s;
    for (const char *r = s; *r;) {
        if (*r != '&') {
            *w++ = *r++;
            continue;
        }
        size_t i;
        for (i = 0; i < sizeof ents / sizeof ents[0]; i++) {
            size_t n = strlen(ents[i].ent);
            if (strncmp(r, ents[i].ent, n) == 0) {
                *w++ = ents[i].c;
                r += n;
                break;
            }
        }
        if (i == sizeof ents / sizeof ents[0])
            return -1;
    }
    *w = '\0';
    return 0;
}

/* Adds up <Size> of every <Contents> entry of a ListObjectsV2 page. */
static int sum_page(const char *body, unsigned long long *bytes, unsigned long long *objects)
{
    for (const char *p = body; (p = strstr(p, "<Contents>")) != NULL;) {
        const char *end = strstr(p, "</Contents>");
        const char *size = strstr(p, "<Size>");
        if (end == NULL || size == NULL || size > end)
            return -1;
        size += 6;
        if (*size < '0' || *size > '9')
            return -1;
        char *stop;
        errno = 0;
        unsigned long long v = strtoull(size, &stop, 10);
        if (errno != 0 || strncmp(stop, "</Size>", 7) != 0 || *bytes > ULLONG_MAX - v)
            return -1;
        *bytes += v;
        (*objects)++;
        p = end + 11;
    }
    return 0;
}

enum s3_result s3_bucket_usage(s3_client *c, int retries, unsigned long long *bytes,
                               unsigned long long *objects, char *err, size_t errsz)
{
    char path[80];
    snprintf(path, sizeof path, "/%s", c->cfg->bucket);
    *bytes = 0;
    *objects = 0;

    char token[4096] = "";
    char prev[4096] = "";
    for (unsigned long page = 0;; page++) {
        char enc[sizeof token * 3];
        struct sbuf query = {0};
        if (token[0] != '\0') {
            if (uri_encode(token, true, enc, sizeof enc) != 0) {
                snprintf(err, errsz, "continuation token too long");
                return S3_FAILED;
            }
            sbuf_appendf(&query, "continuation-token=%s&", enc);
        }
        sbuf_appendf(&query, "list-type=2&max-keys=1000");
        if (query.oom) {
            sbuf_free(&query);
            snprintf(err, errsz, "out of memory");
            return S3_FAILED;
        }

        struct resp_body resp = {.limit = 16u << 20};
        enum s3_result r = S3_FAILED;
        for (int attempt = 1;; attempt++) {
            if (cycle_should_stop()) {
                sbuf_free(&query);
                sbuf_free(&resp.sb);
                snprintf(err, errsz, "interrupted");
                return S3_RETRYABLE;
            }
            sbuf_free(&resp.sb);
            resp.overflow = false;
            r = s3_request(c, "GET", path, query.p, false, NULL, 0, NULL, 0, &resp, err, errsz);
            if (r != S3_RETRYABLE || attempt >= retries)
                break;
            long long delay = attempt >= 6 ? 30 : (1LL << (attempt - 1));
            log_warn("listing the bucket failed (%s); retrying in %llds", err, delay);
            sleep_interruptible(delay);
        }
        sbuf_free(&query);
        if (r != S3_OK) {
            sbuf_free(&resp.sb);
            return r;
        }

        const char *body = resp.sb.p ? resp.sb.p : "";
        char truncated[16];
        xml_field(body, "IsTruncated", truncated, sizeof truncated);
        int bad = resp.overflow || strstr(body, "<ListBucketResult") == NULL ||
                  sum_page(body, bytes, objects) != 0;
        strcpy(prev, token);
        token[0] = '\0';
        if (!bad && strcmp(truncated, "true") == 0) {
            xml_field(body, "NextContinuationToken", token, sizeof token);
            bad = token[0] == '\0' || xml_unescape(token) != 0 || strcmp(token, prev) == 0;
        }
        sbuf_free(&resp.sb);
        if (bad) {
            snprintf(err, errsz, "unexpected ListObjectsV2 response (page %lu)", page + 1);
            return S3_FAILED;
        }
        if (token[0] == '\0')
            return S3_OK;
        if ((page + 1) % 100 == 0)
            log_info("listing the bucket: %llu objects so far", *objects);
    }
}
