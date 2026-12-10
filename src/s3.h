/* SPDX-License-Identifier: MIT */
#ifndef BR2_S3_H
#define BR2_S3_H

#include <stdbool.h>
#include <stddef.h>

/* Connection settings for an S3-compatible endpoint (Cloudflare R2). */
struct s3_config {
    char endpoint[512];   /* "https://host[:port]", no trailing slash, no path */
    char host[300];       /* exact value sent (and signed) as the Host header */
    char region[64];      /* "auto" for R2 */
    char bucket[64];
    char access_key[256];
    char secret_key[256];
    char ca_bundle[512];  /* optional CURLOPT_CAINFO override, "" = default */
};

/* Parses and normalises `url` into cfg->endpoint / cfg->host. Accepts only
 * http(s)://host[:port][/]; drops the port when it is the scheme default.
 * Returns 0, or -1 with a message in `err`. */
int s3_parse_endpoint(struct s3_config *cfg, const char *url, char *err, size_t errsz);

struct sigv4_header {
    const char *name;  /* lowercase */
    const char *value;
};

/* Builds the AWS Signature Version 4 "Authorization" header value.
 * `canonical_uri` must already be URI-encoded. `amz_date` is the
 * YYYYMMDDTHHMMSSZ timestamp also sent as x-amz-date.
 * Returns 0, or -1 on invalid input / out of memory / small buffer. */
int sigv4_authorization(const char *method, const char *canonical_uri, const char *canonical_query,
                        const struct sigv4_header *headers, size_t nheaders,
                        const char *payload_sha256_hex, const char *amz_date,
                        const char *region, const char *service,
                        const char *access_key, const char *secret_key,
                        char *out, size_t outsz);

enum s3_result {
    S3_OK = 0,
    S3_RETRYABLE,  /* transient: network error, 5xx, 429, timeout... */
    S3_FAILED,     /* this object failed permanently */
    S3_FATAL,      /* configuration problem (credentials, bucket, clock): stop everything */
};

typedef struct s3_client s3_client;

/* One client per thread; it keeps its connection alive between requests. */
s3_client *s3_client_new(const struct s3_config *cfg);
void s3_client_free(s3_client *c);

/* Uploads `data` with a single PutObject request. The payload's SHA-256 is
 * signed and a Content-MD5 is sent, so the server rejects corrupted bodies.
 * `content_encoding` may be NULL. */
enum s3_result s3_put_object(s3_client *c, const char *key,
                             const unsigned char *data, size_t len,
                             const char *content_type, const char *content_encoding,
                             char *err, size_t errsz);

/* Sums the size of every object in the bucket with ListObjectsV2 (1000
 * objects per request; each page is retried up to `retries` times). */
enum s3_result s3_bucket_usage(s3_client *c, int retries, unsigned long long *bytes,
                               unsigned long long *objects, char *err, size_t errsz);

#endif
