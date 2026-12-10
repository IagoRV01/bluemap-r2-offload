/* SPDX-License-Identifier: MIT */
#ifndef BR2_TILE_H
#define BR2_TILE_H

#include <stdbool.h>

enum tile_kind {
    TILE_NONE = 0,  /* not a BlueMap tile: never touched */
    TILE_HIRES,     /* tiles/0/...: written once per render, never read back */
    TILE_LOWRES,    /* tiles/1+/...: BlueMap reads them back to update them */
};

/* Classifies a path relative to the scan root, e.g.
 * "maps/world/tiles/0/x1/2/z-3.prbm.gz". Only paths matching the exact
 * BlueMap file-storage tile layout are recognised. */
enum tile_kind tile_classify(const char *relpath);

/* HTTP metadata for a tile file name. When `use_encoding` is true and the
 * tile is compressed with a codec browsers understand, *content_encoding is
 * set (and *content_type describes the decompressed data); otherwise it is
 * NULL and the bytes are described as-is. */
void tile_content_meta(const char *relpath, bool use_encoding,
                       const char **content_type, const char **content_encoding);

#endif
