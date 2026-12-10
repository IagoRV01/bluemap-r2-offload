/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "s3.h"
#include "tile.h"
#include "util.h"

#include <stdio.h>
#include <string.h>

static int failures;
static int checks;

#define CHECK(cond)                                                                 \
    do {                                                                            \
        checks++;                                                                   \
        if (!(cond)) {                                                              \
            failures++;                                                             \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
        }                                                                           \
    } while (0)

#define CHECK_STR(a, b)                                                                         \
    do {                                                                                        \
        checks++;                                                                               \
        if (strcmp((a), (b)) != 0) {                                                            \
            failures++;                                                                         \
            fprintf(stderr, "%s:%d: expected\n  '%s'\ngot\n  '%s'\n", __FILE__, __LINE__, (b), (a)); \
        }                                                                                       \
    } while (0)

static const char *AK = "AKIAIOSFODNN7EXAMPLE";
static const char *SK = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
static const char *EMPTY_SHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/* Test vectors from the AWS documentation, "Signature Calculations for the
 * Authorization Header: Transferring Payload in a Single Chunk (AWS
 * Signature Version 4)". */
static void test_sigv4_vectors(void)
{
    char out[1024];

    /* GET Object */
    struct sigv4_header get_hdrs[] = {
        {"x-amz-date", "20130524T000000Z"},
        {"host", "examplebucket.s3.amazonaws.com"},
        {"x-amz-content-sha256", EMPTY_SHA},
        {"range", "bytes=0-9"},
    };
    CHECK(sigv4_authorization("GET", "/test.txt", "", get_hdrs, 4, EMPTY_SHA, "20130524T000000Z",
                              "us-east-1", "s3", AK, SK, out, sizeof out) == 0);
    CHECK_STR(out, "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, "
                   "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, "
                   "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41");

    /* PUT Object (also exercises URI encoding of '$') */
    char uri[64];
    CHECK(uri_encode("/test$file.text", false, uri, sizeof uri) == 0);
    CHECK_STR(uri, "/test%24file.text");
    const char *put_sha = "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072";
    struct sigv4_header put_hdrs[] = {
        {"date", "Fri, 24 May 2013 00:00:00 GMT"},
        {"host", "examplebucket.s3.amazonaws.com"},
        {"x-amz-date", "20130524T000000Z"},
        {"x-amz-storage-class", "REDUCED_REDUNDANCY"},
        {"x-amz-content-sha256", put_sha},
    };
    CHECK(sigv4_authorization("PUT", uri, "", put_hdrs, 5, put_sha, "20130524T000000Z", "us-east-1",
                              "s3", AK, SK, out, sizeof out) == 0);
    CHECK(strstr(out, "SignedHeaders=date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class,") != NULL);
    CHECK(strstr(out, "Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd") != NULL);

    /* GET Bucket lifecycle (query string) */
    struct sigv4_header lc_hdrs[] = {
        {"host", "examplebucket.s3.amazonaws.com"},
        {"x-amz-date", "20130524T000000Z"},
        {"x-amz-content-sha256", EMPTY_SHA},
    };
    CHECK(sigv4_authorization("GET", "/", "lifecycle=", lc_hdrs, 3, EMPTY_SHA, "20130524T000000Z",
                              "us-east-1", "s3", AK, SK, out, sizeof out) == 0);
    CHECK(strstr(out, "Signature=fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543") != NULL);

    /* Whitespace in header values is trimmed and collapsed. */
    struct sigv4_header ws_hdrs[] = {
        {"x-amz-date", "20130524T000000Z"},
        {"host", "  examplebucket.s3.amazonaws.com "},
        {"x-amz-content-sha256", EMPTY_SHA},
        {"range", "bytes=0-9"},
    };
    CHECK(sigv4_authorization("GET", "/test.txt", "", ws_hdrs, 4, EMPTY_SHA, "20130524T000000Z",
                              "us-east-1", "s3", AK, SK, out, sizeof out) == 0);
    CHECK(strstr(out, "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41") != NULL);

    /* Invalid input is rejected. */
    struct sigv4_header bad_name[] = {{"Host", "x"}};
    CHECK(sigv4_authorization("GET", "/", "", bad_name, 1, EMPTY_SHA, "20130524T000000Z", "auto", "s3", AK,
                              SK, out, sizeof out) == -1);
    struct sigv4_header dup[] = {{"host", "x"}, {"host", "y"}};
    CHECK(sigv4_authorization("GET", "/", "", dup, 2, EMPTY_SHA, "20130524T000000Z", "auto", "s3", AK, SK,
                              out, sizeof out) == -1);
    struct sigv4_header crlf[] = {{"host", "x\r\nevil: 1"}};
    CHECK(sigv4_authorization("GET", "/", "", crlf, 1, EMPTY_SHA, "20130524T000000Z", "auto", "s3", AK, SK,
                              out, sizeof out) == -1);
    CHECK(sigv4_authorization("GET", "/", "", lc_hdrs, 3, EMPTY_SHA, "2013-05-24", "auto", "s3", AK, SK,
                              out, sizeof out) == -1);
    CHECK(sigv4_authorization("GET", "/test.txt", "", get_hdrs, 4, EMPTY_SHA, "20130524T000000Z",
                              "us-east-1", "s3", AK, SK, out, 40) == -1);
}

static void test_encoding(void)
{
    char out[64];
    CHECK(uri_encode("maps/world/tiles/0/x-1/2/z-3.prbm.gz", false, out, sizeof out) == 0);
    CHECK_STR(out, "maps/world/tiles/0/x-1/2/z-3.prbm.gz");
    CHECK(uri_encode("a b/c+d~e", false, out, sizeof out) == 0);
    CHECK_STR(out, "a%20b/c%2Bd~e");
    CHECK(uri_encode("a/b", true, out, sizeof out) == 0);
    CHECK_STR(out, "a%2Fb");
    CHECK(uri_encode("\xc3\xb1", false, out, sizeof out) == 0);
    CHECK_STR(out, "%C3%B1");
    CHECK(uri_encode("abcd", false, out, 4) == -1);
    CHECK(uri_encode("abc", false, out, 4) == 0);
    CHECK(uri_encode(" ", false, out, 3) == -1);
    CHECK(uri_encode("", false, out, 0) == -1);

    CHECK(base64_encode((const unsigned char *)"", 0, out, sizeof out) == 0);
    CHECK_STR(out, "");
    CHECK(base64_encode((const unsigned char *)"f", 1, out, sizeof out) == 0);
    CHECK_STR(out, "Zg==");
    CHECK(base64_encode((const unsigned char *)"fo", 2, out, sizeof out) == 0);
    CHECK_STR(out, "Zm8=");
    CHECK(base64_encode((const unsigned char *)"foobar", 6, out, sizeof out) == 0);
    CHECK_STR(out, "Zm9vYmFy");
    CHECK(base64_encode((const unsigned char *)"foobar", 6, out, 8) == -1);
    CHECK(base64_encode((const unsigned char *)"foobar", 6, out, 9) == 0);

    unsigned char bytes[] = {0x00, 0xab, 0xff};
    hex_encode(bytes, 3, out);
    CHECK_STR(out, "00abff");
}

static void test_parsers(void)
{
    long long s;
    CHECK(parse_duration("24", &s) == 0 && s == 86400);
    CHECK(parse_duration("24h", &s) == 0 && s == 86400);
    CHECK(parse_duration("90m", &s) == 0 && s == 5400);
    CHECK(parse_duration("2d", &s) == 0 && s == 172800);
    CHECK(parse_duration("61s", &s) == 0 && s == 61);
    CHECK(parse_duration("", &s) == -1);
    CHECK(parse_duration("-1", &s) == -1);
    CHECK(parse_duration(" 5", &s) == -1);
    CHECK(parse_duration("5x", &s) == -1);
    CHECK(parse_duration("5hh", &s) == -1);
    CHECK(parse_duration("99999999999999999999", &s) == -1);
    CHECK(parse_duration("9223372036854775807d", &s) == -1);

    unsigned long long b;
    CHECK(parse_size("64M", &b) == 0 && b == 64ULL << 20);
    CHECK(parse_size("1k", &b) == 0 && b == 1024);
    CHECK(parse_size("10", &b) == 0 && b == 10);
    CHECK(parse_size("1T", &b) == 0 && b == 1ULL << 40);
    CHECK(parse_size("9.5GB", &b) == 0 && b == 9500000000ULL);
    CHECK(parse_size("9.5G", &b) == 0 && b == 9ULL * (1ULL << 30) + (1ULL << 29));
    CHECK(parse_size("8GiB", &b) == 0 && b == 8ULL << 30);
    CHECK(parse_size("1.5k", &b) == 0 && b == 1536);
    CHECK(parse_size("0.001KB", &b) == 0 && b == 1);
    CHECK(parse_size("2.25MB", &b) == 0 && b == 2250000);
    CHECK(parse_size("0", &b) == 0 && b == 0);
    CHECK(parse_size("100B", &b) == 0 && b == 100);
    CHECK(parse_size("1.5", &b) == -1);       /* fraction of a byte */
    CHECK(parse_size("1.", &b) == -1);
    CHECK(parse_size(".5G", &b) == -1);
    CHECK(parse_size("1.1234567891GB", &b) == -1); /* more than 9 decimals */
    CHECK(parse_size("9.5 GB", &b) == -1);
    CHECK(parse_size("9,5GB", &b) == 0 && b == 9500000000ULL);
    CHECK(parse_size("9,5,1GB", &b) == -1);
    CHECK(parse_size("1gb", &b) == -1);
    CHECK(parse_size("16777216TB", &b) == 0);
    CHECK(parse_size("18446744TB", &b) == 0);
    CHECK(parse_size("18446745TB", &b) == -1);
    CHECK(parse_size("-1", &b) == -1);
    CHECK(parse_size("18446744073709551615G", &b) == -1);

    long l;
    CHECK(parse_long("4", 1, 64, &l) == 0 && l == 4);
    CHECK(parse_long("0", 1, 64, &l) == -1);
    CHECK(parse_long("65", 1, 64, &l) == -1);
    CHECK(parse_long("4a", 1, 64, &l) == -1);
    CHECK(parse_long("", 1, 64, &l) == -1);
}

static void test_endpoint(void)
{
    struct s3_config c;
    char err[256];
    memset(&c, 0, sizeof c);
    CHECK(s3_parse_endpoint(&c, "https://abc.r2.cloudflarestorage.com", err, sizeof err) == 0);
    CHECK_STR(c.host, "abc.r2.cloudflarestorage.com");
    CHECK_STR(c.endpoint, "https://abc.r2.cloudflarestorage.com");
    CHECK(s3_parse_endpoint(&c, "https://abc.r2.cloudflarestorage.com/", err, sizeof err) == 0);
    CHECK_STR(c.endpoint, "https://abc.r2.cloudflarestorage.com");
    CHECK(s3_parse_endpoint(&c, "https://h.example:443", err, sizeof err) == 0);
    CHECK_STR(c.host, "h.example");
    CHECK(s3_parse_endpoint(&c, "http://127.0.0.1:9000", err, sizeof err) == 0);
    CHECK_STR(c.host, "127.0.0.1:9000");
    CHECK_STR(c.endpoint, "http://127.0.0.1:9000");
    CHECK(s3_parse_endpoint(&c, "http://[::1]:9000", err, sizeof err) == 0);
    CHECK_STR(c.host, "[::1]:9000");
    CHECK(s3_parse_endpoint(&c, "ftp://x", err, sizeof err) == -1);
    CHECK(s3_parse_endpoint(&c, "https://", err, sizeof err) == -1);
    CHECK(s3_parse_endpoint(&c, "https://h/bucket", err, sizeof err) == -1);
    CHECK(s3_parse_endpoint(&c, "https://user@h", err, sizeof err) == -1);
    CHECK(s3_parse_endpoint(&c, "https://h:0", err, sizeof err) == -1);
    CHECK(s3_parse_endpoint(&c, "https://h:70000", err, sizeof err) == -1);
    CHECK(s3_parse_endpoint(&c, "https://h:", err, sizeof err) == -1);
    CHECK(s3_parse_endpoint(&c, "https://[::1", err, sizeof err) == -1);
}

static void test_classify(void)
{
    CHECK(tile_classify("maps/world/tiles/0/x1/z2.prbm") == TILE_HIRES);
    CHECK(tile_classify("maps/world/tiles/0/x-1/2/z-3.prbm.gz") == TILE_HIRES);
    CHECK(tile_classify("maps/world/tiles/0/x1/z1/0.prbm.zst") == TILE_HIRES);
    CHECK(tile_classify("maps/world/tiles/0/x1/z1/0.prbm.deflate") == TILE_HIRES);
    CHECK(tile_classify("maps/world/tiles/0/x1/z1/0.prbm.lz4") == TILE_HIRES);
    CHECK(tile_classify("maps/world/tiles/0/x1/z2.json.gz") == TILE_HIRES);
    CHECK(tile_classify("tiles/0/x1/z2.prbm") == TILE_HIRES);        /* root = map dir */
    CHECK(tile_classify("maps/tiles/tiles/0/x1/z2.prbm") == TILE_HIRES); /* map named "tiles" */
    CHECK(tile_classify("maps/world/tiles/1/x0/z0.png") == TILE_LOWRES);
    CHECK(tile_classify("maps/world/tiles/3/x-1/z-1.png") == TILE_LOWRES);

    CHECK(tile_classify("maps/world/tiles/0/x1/z2.prbm.gz.filepart") == TILE_NONE);
    CHECK(tile_classify("maps/world/tiles/0/x1/z2.prbm.gz.1.filepart") == TILE_NONE);
    CHECK(tile_classify("maps/world/tiles/0/x1/z2.prbm.gz.r2offload-1-1.tmp") == TILE_NONE);
    CHECK(tile_classify("maps/world/tiles/0/x1/z2.png") == TILE_NONE);   /* png is never hires */
    CHECK(tile_classify("maps/world/tiles/1/x1/z2.prbm") == TILE_NONE);  /* prbm is never lowres */
    CHECK(tile_classify("maps/world/tiles/00/x1/z2.prbm") == TILE_NONE);
    CHECK(tile_classify("maps/world/tiles/0/x1//z2.prbm") == TILE_NONE);
    CHECK(tile_classify("maps/world/tiles/0/x1/.prbm") == TILE_NONE);
    CHECK(tile_classify("maps/world/tiles/0/x1/zz.prbm") == TILE_NONE);
    CHECK(tile_classify("maps/world/tiles/0/../x1/z2.prbm") == TILE_NONE);
    CHECK(tile_classify("maps/world/tiles/0/a1/z2.prbm") == TILE_NONE);
    CHECK(tile_classify("maps/world/tiles/0/") == TILE_NONE);
    CHECK(tile_classify("maps/world/tiles/0") == TILE_NONE);
    CHECK(tile_classify("maps/world/mytiles/0/x1/z2.prbm") == TILE_NONE);
    CHECK(tile_classify("maps/world/rstate/x1/z2.tiles.dat") == TILE_NONE);
    CHECK(tile_classify("maps/world/settings.json") == TILE_NONE);
    CHECK(tile_classify("maps/world/textures.json.gz") == TILE_NONE);
    CHECK(tile_classify("maps/world/live/markers.json") == TILE_NONE);
    CHECK(tile_classify("maps/world/assets/x1.png") == TILE_NONE);

    const char *ct, *ce;
    tile_content_meta("a/z1.prbm.gz", false, &ct, &ce);
    CHECK_STR(ct, "application/gzip");
    CHECK(ce == NULL);
    tile_content_meta("a/z1.prbm.gz", true, &ct, &ce);
    CHECK_STR(ct, "application/octet-stream");
    CHECK(ce != NULL && strcmp(ce, "gzip") == 0);
    tile_content_meta("a/z1.prbm.lz4", true, &ct, &ce);
    CHECK_STR(ct, "application/octet-stream");
    CHECK(ce == NULL);
    tile_content_meta("a/z1.png", true, &ct, &ce);
    CHECK_STR(ct, "image/png");
    CHECK(ce == NULL);
    tile_content_meta("a/z1.json.gz", true, &ct, &ce);
    CHECK_STR(ct, "application/json");
    CHECK(ce != NULL && strcmp(ce, "gzip") == 0);
}

int main(void)
{
    g_log_level = L_ERROR;
    test_sigv4_vectors();
    test_encoding();
    test_parsers();
    test_endpoint();
    test_classify();
    printf("%d/%d checks passed\n", checks - failures, checks);
    return failures == 0 ? 0 : 1;
}
