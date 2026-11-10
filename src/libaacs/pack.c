/*
 * This file is part of libaacs
 * Copyright (C) 2026  VideoLAN
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library. If not, see
 * <http://www.gnu.org/licenses/>.
 */

#if HAVE_CONFIG_H
#include "config.h"
#endif

#include "pack.h"

#include "crypto.h"

#include "util/logging.h"
#include "util/macro.h"

#include <string.h>

#define DBG_PACK DBG_AACS

static int _first_packet(const uint8_t *p, size_t len)
{
    if (len < 14) {
        return -1;
    }
    if (p[0] || p[1] || p[2] != 0x01 || p[3] != 0xBA) {
        return -1;
    }
    if ((p[4] & 0xc0) != 0x40) {
        return -1;
    }
    return 14 + (p[13] & 7);
}

static int _has_pes_flags(uint8_t sid)
{
    return sid >= 0xbd && sid != 0xbe && sid != 0xbf;
}

static int _nav_cpi(const uint8_t *p, size_t len, int start, uint8_t *cpi_out)
{
    int q = start;

    while (q + 7 <= (int)len && !p[q] && !p[q + 1] && p[q + 2] == 0x01) {
        unsigned len_pes = MKINT_BE16(p + q + 4);

        if (p[q + 3] == 0xbf && p[q + 6] == 0x04) {
            /* GCI: sub_stream_id + 12 bytes, then 16-byte CPI */
            if (len_pes < 1 + 12 + 16) {
                return 0;
            }
            if (q + 7 + 12 + 16 > (int)len) {
                return 0;
            }
            if (cpi_out) {
                memcpy(cpi_out, p + q + 7 + 12, 16);
            }
            return 1;
        }

        q += 6 + (int)len_pes;
    }

    return 0;
}

aacs_pack_kind pack_classify(const uint8_t *buf, size_t len,
                             uint8_t *cpi_out, int *cpi_found)
{
    int o;
    uint8_t sid;

    if (cpi_out) {
        memset(cpi_out, 0, 16);
    }
    if (cpi_found) {
        *cpi_found = 0;
    }

    if (!buf || len < AACS_PACK_LEN) {
        return AACS_PACK_CLEAR;
    }

    o = _first_packet(buf, len);
    if (o < 0 || o + 7 > (int)len || buf[o] || buf[o + 1] || buf[o + 2] != 0x01) {
        return AACS_PACK_CLEAR;
    }

    sid = buf[o + 3];

    if (sid == 0xbb) {
        if (_nav_cpi(buf, len, o, cpi_out) && cpi_found) {
            *cpi_found = 1;
        }
        return AACS_PACK_NAV;
    }

    if (sid == 0xbf && buf[o + 6] == 0x08) {
        return AACS_PACK_HIGHLIGHT;
    }

    if (_has_pes_flags(sid) && (buf[o + 6] & 0xc0) == 0x80) {
        if (buf[o + 6] & 0x30) {
            return AACS_PACK_SCRAMBLED;
        }
        return AACS_PACK_CLEAR;
    }

    return AACS_PACK_CLEAR;
}

int pack_cpi_title_slot(const uint8_t *cpi)
{
    if (!cpi) {
        return -1;
    }

    switch (cpi[0] >> 6) {
    case 0:
        return 0;
    case 2:
        return MKINT_BE16(cpi + 1);
    default:
        return -1;
    }
}

int pack_decrypt(uint8_t *buf, const uint8_t *kt, const uint8_t *cpi)
{
    uint8_t d[16];
    uint8_t kc[16];
    crypto_error_t err;
    int o;

    if (!buf || !kt || !cpi) {
        return 0;
    }

    memcpy(d, buf + 84, 4);
    memcpy(d + 4, cpi + 4, 12);

    err = crypto_aes_g(kt, d, kc);
    if (err) {
        LOG_CRYPTO_ERROR(DBG_PACK, "AES-G pack key failed", err);
        return 0;
    }

    err = crypto_aacs_decrypt(kc, buf + AACS_PACK_CLEAR_LEN,
                              AACS_PACK_LEN - AACS_PACK_CLEAR_LEN, NULL, 0);
    memset(kc, 0, sizeof(kc));
    if (err) {
        LOG_CRYPTO_ERROR(DBG_PACK, "pack CBC decrypt failed", err);
        return 0;
    }

    o = _first_packet(buf, AACS_PACK_LEN);
    if (o >= 0 && o + 7 <= AACS_PACK_LEN &&
        _has_pes_flags(buf[o + 3]) && (buf[o + 6] & 0xc0) == 0x80) {
        buf[o + 6] &= (uint8_t)~0x30;
    }

    return 1;
}

int pack_payload_ok(const uint8_t *buf)
{
    int q;
    int tested = 0;

    if (!buf) {
        return -1;
    }

    q = _first_packet(buf, AACS_PACK_LEN);
    if (q < 0) {
        return -1;
    }

    while (q + 6 <= AACS_PACK_LEN) {
        unsigned len_pes;

        if (buf[q] || buf[q + 1] || buf[q + 2] != 0x01) {
            if (q >= AACS_PACK_CLEAR_LEN) {
                return 0;
            }
            return tested ? 1 : -1;
        }

        if (q >= AACS_PACK_CLEAR_LEN) {
            tested = 1;
        }

        len_pes = MKINT_BE16(buf + q + 4);

        if (buf[q + 3] == 0xbd && (buf[q + 6] & 0xc0) == 0x80) {
            int hd = q + 9 + buf[q + 8];
            if (hd + 4 <= AACS_PACK_LEN) {
                uint8_t sub = buf[hd];
                if ((sub >= 0x80 && sub <= 0x87) || (sub >= 0xc0 && sub <= 0xc7)) {
                    unsigned ptr = MKINT_BE16(buf + hd + 2);
                    int at = hd + 3 + (int)ptr;
                    int end = q + 6 + (int)len_pes;
                    if (end > AACS_PACK_LEN) {
                        end = AACS_PACK_LEN;
                    }
                    if (ptr != 0 && at >= AACS_PACK_CLEAR_LEN && at + 2 <= end) {
                        if (buf[at] != 0x0b || buf[at + 1] != 0x77) {
                            return 0;
                        }
                        tested = 1;
                    }
                }
            }
        }

        q += 6 + (int)len_pes;
    }

    return tested ? 1 : -1;
}
