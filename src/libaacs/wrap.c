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

#include "wrap.h"

#include "crypto.h"

#include "util/logging.h"
#include "util/macro.h"

#include <string.h>

#define DBG_WRAP DBG_AACS

static int _is_wrapper(const uint8_t *buf, size_t len)
{
    return buf && len >= AACS_WRAP_HEADER_LEN &&
           buf[0] == 'A' && buf[1] == 'A' && buf[2] == 'C' && buf[3] == 'S';
}

static int _name_ends_aacs(const uint8_t *name, size_t max_len)
{
    size_t n = 0;

    while (n < max_len && name[n]) {
        if (name[n] < 0x20 || name[n] >= 0x7f) {
            return 0;
        }
        n++;
    }
    if (n <= 5) {
        return 0;
    }
    return name[n - 5] == '.' &&
           name[n - 4] == 'A' &&
           name[n - 3] == 'A' &&
           name[n - 2] == 'C' &&
           name[n - 1] == 'S';
}

int wrap_encrypted(const uint8_t *buf, size_t len)
{
    if (!_is_wrapper(buf, len)) {
        return 0;
    }
    return !_name_ends_aacs(buf + AACS_WRAP_NAME_OFF, AACS_WRAP_NAME_LEN);
}

static int _decrypt_with_kt(uint8_t *buf, size_t len, const uint8_t *kt)
{
    uint8_t name[AACS_WRAP_NAME_LEN];
    uint32_t data_size;
    size_t span;
    crypto_error_t err;

    data_size = MKINT_BE24(buf + 8);
    if (AACS_WRAP_HEADER_LEN + (size_t)data_size < AACS_WRAP_HEADER_LEN) {
        return 0; /* overflow */
    }

    /* Probe: decrypt a copy of the name field alone (272 bytes = 17 blocks). */
    memcpy(name, buf + AACS_WRAP_NAME_OFF, AACS_WRAP_NAME_LEN);
    err = crypto_aacs_decrypt(kt, name, AACS_WRAP_NAME_LEN, NULL, 0);
    if (err) {
        LOG_CRYPTO_ERROR(DBG_WRAP, "wrapped name decrypt failed", err);
        return 0;
    }
    if (!_name_ends_aacs(name, AACS_WRAP_NAME_LEN)) {
        return 0;
    }

    span = ((size_t)AACS_WRAP_NAME_LEN + (size_t)data_size) / 16 * 16;
    if (span > len - AACS_WRAP_NAME_OFF) {
        span = (len - AACS_WRAP_NAME_OFF) / 16 * 16;
    }
    if (!span) {
        return 0;
    }

    err = crypto_aacs_decrypt(kt, buf + AACS_WRAP_NAME_OFF, span, NULL, 0);
    if (err) {
        LOG_CRYPTO_ERROR(DBG_WRAP, "wrapped entry decrypt failed", err);
        return 0;
    }

    return 1;
}

int wrap_decrypt(uint8_t *buf, size_t len, const AACS_TKF *tkf)
{
    unsigned slot;

    if (!_is_wrapper(buf, len) || !tkf) {
        return 0;
    }

    slot = MKINT_BE16(buf + 5);
    if (slot < 1 || slot > AACS_TKF_SLOTS || !tkf->present[slot]) {
        return 0;
    }

    return _decrypt_with_kt(buf, len, tkf->key[slot]);
}

static int _decrypt_one_any(uint8_t *buf, size_t len,
                            AACS_TKF * const *tkfs, unsigned n)
{
    unsigned i;

    if (!wrap_encrypted(buf, len)) {
        return 1;
    }

    for (i = 0; i < n; i++) {
        if (tkfs[i] && wrap_decrypt(buf, len, tkfs[i])) {
            return 1;
        }
    }

    return 0;
}

static int _is_aca(const uint8_t *buf, size_t len)
{
    return buf && len >= 32 &&
           !memcmp(buf, "HDDVDACA", 8);
}

static int _decrypt_aca(uint8_t *buf, size_t len,
                        AACS_TKF * const *tkfs, unsigned n)
{
    unsigned count, i;
    size_t p = 32;
    int any_encrypted = 0;

    count = MKINT_BE16(buf + 12);

    for (i = 0; i < count; i++) {
        uint32_t off, size;
        uint8_t name_len;

        if (p + 14 > len) {
            break;
        }
        off = MKINT_BE32(buf + p);
        size = MKINT_BE32(buf + p + 4);
        name_len = buf[p + 13];
        if (p + 14 + name_len + 32 > len) {
            break;
        }
        p += 14 + (size_t)name_len + 32;

        if (off >= len || size == 0) {
            continue;
        }
        if (size > len - off) {
            size = (uint32_t)(len - off);
        }

        if (!wrap_encrypted(buf + off, size)) {
            continue;
        }
        any_encrypted = 1;
        if (!_decrypt_one_any(buf + off, size, tkfs, n)) {
            return 0;
        }
    }

    (void)any_encrypted;
    return 1;
}

int wrap_decrypt_buffer(uint8_t *buf, size_t len,
                        AACS_TKF * const *tkfs, unsigned n)
{
    if (!buf || !tkfs || !n) {
        return 0;
    }

    if (_is_aca(buf, len)) {
        return _decrypt_aca(buf, len, tkfs, n);
    }

    if (!_is_wrapper(buf, len)) {
        return 1; /* not a wrapper — nothing to do */
    }

    return _decrypt_one_any(buf, len, tkfs, n);
}
