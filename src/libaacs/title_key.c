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

#include "title_key.h"

#include "crypto.h"

#include "util/logging.h"
#include "util/macro.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define DBG_TK DBG_AACS

static const uint8_t tkf_magic[12] = {
    'D','V','D','_','H','D','_','V','_','T','K','F'
};

void tk_free(AACS_TKF **pp)
{
    if (pp && *pp) {
        /* erase sensitive data */
        memset(*pp, 0, sizeof(**pp));
        X_FREE(*pp);
    }
}

AACS_TKF *tk_parse(const void *data, size_t len, const uint8_t *vuk)
{
    const uint8_t *p = data;
    uint8_t mac[16];
    crypto_error_t err;
    unsigned i;
    AACS_TKF *tk;

    if (!data || !vuk || len != AACS_TKF_LEN) {
        BD_DEBUG(DBG_TK | DBG_CRIT, "Invalid title key file length %zu\n", len);
        return NULL;
    }

    if (memcmp(p, tkf_magic, 12)) {
        BD_DEBUG(DBG_TK | DBG_CRIT, "Not a video title key file\n");
        return NULL;
    }

    err = crypto_aes_cmac(p, AACS_TKF_MAC_OFF, vuk, mac);
    if (err) {
        LOG_CRYPTO_ERROR(DBG_TK, "title key file CMAC failed", err);
        return NULL;
    }

    if (memcmp(mac, p + AACS_TKF_MAC_OFF, 16)) {
        BD_DEBUG(DBG_TK | DBG_CRIT, "Title key file MAC mismatch (wrong VUK?)\n");
        return NULL;
    }

    tk = calloc(1, sizeof(*tk));
    if (!tk) {
        BD_DEBUG(DBG_TK | DBG_CRIT, "Out of memory\n");
        return NULL;
    }

    memcpy(tk->playlist, p + 16, 12);
    tk->playlist[12] = 0;

    crypto_aacs_title_hash(p, AACS_TKF_LEN, tk->disc_id);

    for (i = 0; i < AACS_TKF_SLOTS; i++) {
        const uint8_t *e = p + AACS_TKF_ENTRY_OFF + i * AACS_TKF_ENTRY_LEN;

        if (!(e[0] & 0x80)) {
            continue;
        }

        err = crypto_aes128d(vuk, e + 4, tk->key[i + 1]);
        if (err) {
            LOG_CRYPTO_ERROR(DBG_TK, "decrypting title key failed", err);
            tk_free(&tk);
            return NULL;
        }

        tk->present[i + 1] = 1;
        tk->num_keys++;
    }

    BD_DEBUG(DBG_TK, "Title key file %s: %u keys\n", tk->playlist, tk->num_keys);

    return tk;
}
