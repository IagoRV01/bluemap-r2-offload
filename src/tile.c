/* SPDX-License-Identifier: MIT */
#include "tile.h"

#include <stddef.h>
#include <string.h>

/* Suffixes BlueMap's FileMapStorage produces: ".prbm" + compression suffix
 * for hires tiles, ".png" for lowres tiles. ".json[.gz]" is the hires format
 * of BlueMap 3.x. */
static const char *const hires_ext[] = {
    ".prbm", ".prbm.gz", ".prbm.deflate", ".prbm.zst", ".prbm.lz4", ".json", ".json.gz", NULL,
};
static const char *const lowres_ext[] = {".png", NULL};

static bool is_grid_char(char c)
{
    return (c >= '0' && c <= '9') || c == 'x' || c == 'z' || c == '-';
}

static const char *match_ext(const char *name, size_t len, const char *const *exts)
{
    for (const char *const *e = exts; *e != NULL; e++) {
        size_t el = strlen(*e);
        if (len > el && memcmp(name + len - el, *e, el) == 0)
            return *e;
    }
    return NULL;
}

/* "x1/2/z-3.prbm.gz": grid components made of [xz0-9-], the last one
 * followed by the extension. Every component must contain a digit, as
 * BlueMap splits the encoded position after each digit. */
static bool grid_path_ok(const char *p, const char *const *exts)
{
    if (*p == '\0')
        return false;
    for (;;) {
        const char *slash = strchr(p, '/');
        size_t clen = slash ? (size_t)(slash - p) : strlen(p);
        if (clen == 0)
            return false;
        size_t base = clen;
        if (slash == NULL) {
            const char *ext = match_ext(p, clen, exts);
            if (ext == NULL)
                return false;
            base = clen - strlen(ext);
        }
        bool digit = false;
        for (size_t i = 0; i < base; i++) {
            if (!is_grid_char(p[i]))
                return false;
            if (p[i] >= '0' && p[i] <= '9')
                digit = true;
        }
        if (base == 0 || !digit)
            return false;
        if (slash == NULL)
            return true;
        p = slash + 1;
    }
}

enum tile_kind tile_classify(const char *rel)
{
    /* Find the last "tiles/" path component. */
    const char *t = NULL;
    for (const char *p = rel; (p = strstr(p, "tiles/")) != NULL; p++)
        if (p == rel || p[-1] == '/')
            t = p;
    if (t == NULL)
        return TILE_NONE;

    const char *lod = t + 6;
    const char *q = lod;
    while (*q >= '0' && *q <= '9')
        q++;
    if (q == lod || *q != '/' || q - lod > 3)
        return TILE_NONE;
    if (lod[0] == '0' && q - lod > 1)
        return TILE_NONE; /* leading zero: not a BlueMap lod directory */

    bool hires = (q - lod == 1 && lod[0] == '0');
    if (!grid_path_ok(q + 1, hires ? hires_ext : lowres_ext))
        return TILE_NONE;
    return hires ? TILE_HIRES : TILE_LOWRES;
}

static bool ends_with(const char *s, const char *suffix)
{
    size_t a = strlen(s), b = strlen(suffix);
    return a >= b && memcmp(s + a - b, suffix, b) == 0;
}

void tile_content_meta(const char *rel, bool use_encoding,
                       const char **content_type, const char **content_encoding)
{
    *content_encoding = NULL;

    if (ends_with(rel, ".png")) {
        *content_type = "image/png";
    } else if (ends_with(rel, ".json")) {
        *content_type = "application/json";
    } else if (ends_with(rel, ".prbm")) {
        *content_type = "application/octet-stream";
    } else if (use_encoding && ends_with(rel, ".json.gz")) {
        *content_type = "application/json";
        *content_encoding = "gzip";
    } else if (use_encoding && ends_with(rel, ".prbm.gz")) {
        *content_type = "application/octet-stream";
        *content_encoding = "gzip";
    } else if (use_encoding && ends_with(rel, ".prbm.deflate")) {
        *content_type = "application/octet-stream";
        *content_encoding = "deflate";
    } else if (use_encoding && ends_with(rel, ".prbm.zst")) {
        *content_type = "application/octet-stream";
        *content_encoding = "zstd";
    } else if (ends_with(rel, ".gz")) {
        *content_type = "application/gzip";
    } else if (ends_with(rel, ".zst")) {
        *content_type = "application/zstd";
    } else {
        *content_type = "application/octet-stream";
    }
}
