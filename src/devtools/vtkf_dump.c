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

#include "libaacs/title_key.h"
#include "libaacs/crypto.h"
#include "util/strutl.h"
#include "util/macro.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "read_file.h"

static void _tk_dump(const AACS_TKF *tk)
{
    unsigned i, j;
    char hex[41];

    printf("Playlist: %s\n", tk->playlist);
    printf("Disc ID:  %s\n", str_print_hex(hex, tk->disc_id, 20));
    printf("Keys:     %u\n", tk->num_keys);

    for (i = 1; i <= AACS_TKF_SLOTS; i++) {
        if (!tk->present[i]) {
            continue;
        }
        printf("  slot %u: ", i);
        for (j = 0; j < 16; j++) {
            printf("%02x", tk->key[i][j]);
        }
        printf("\n");
    }
}

static int _self_test(void)
{
    static const uint8_t vuk[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };
    static const uint8_t kt1[16] = {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    static const uint8_t kt3[16] = {
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f
    };
    uint8_t buf[AACS_TKF_LEN];
    uint8_t enc[16];
    AACS_TKF *tk;
    crypto_error_t err;

    if (!crypto_init()) {
        fprintf(stderr, "crypto_init failed\n");
        return 1;
    }

    memset(buf, 0, sizeof(buf));
    memcpy(buf, "DVD_HD_V_TKF", 12);
    buf[12] = (AACS_TKF_LEN >> 24) & 0xff;
    buf[13] = (AACS_TKF_LEN >> 16) & 0xff;
    buf[14] = (AACS_TKF_LEN >> 8) & 0xff;
    buf[15] = AACS_TKF_LEN & 0xff;
    memcpy(buf + 16, "VPLST000.XPL", 12);

    /* slot 1 */
    buf[AACS_TKF_ENTRY_OFF] = 0x80;
    err = crypto_aes128e(vuk, kt1, enc);
    if (err) {
        fprintf(stderr, "encrypt slot 1 failed\n");
        return 1;
    }
    memcpy(buf + AACS_TKF_ENTRY_OFF + 4, enc, 16);

    /* slot 3 */
    buf[AACS_TKF_ENTRY_OFF + 2 * AACS_TKF_ENTRY_LEN] = 0x80;
    err = crypto_aes128e(vuk, kt3, enc);
    if (err) {
        fprintf(stderr, "encrypt slot 3 failed\n");
        return 1;
    }
    memcpy(buf + AACS_TKF_ENTRY_OFF + 2 * AACS_TKF_ENTRY_LEN + 4, enc, 16);

    err = crypto_aes_cmac(buf, AACS_TKF_MAC_OFF, vuk, buf + AACS_TKF_MAC_OFF);
    if (err) {
        fprintf(stderr, "CMAC failed\n");
        return 1;
    }

    tk = tk_parse(buf, sizeof(buf), vuk);
    if (!tk) {
        fprintf(stderr, "tk_parse failed\n");
        return 1;
    }

    if (strcmp(tk->playlist, "VPLST000.XPL") ||
        tk->num_keys != 2 ||
        !tk->present[1] || !tk->present[3] ||
        tk->present[2] ||
        memcmp(tk->key[1], kt1, 16) ||
        memcmp(tk->key[3], kt3, 16)) {
        fprintf(stderr, "self-test mismatch\n");
        _tk_dump(tk);
        tk_free(&tk);
        return 1;
    }

    /* wrong VUK must fail */
    {
        uint8_t bad_vuk[16];
        memcpy(bad_vuk, vuk, 16);
        bad_vuk[0] ^= 0xff;
        if (tk_parse(buf, sizeof(buf), bad_vuk)) {
            fprintf(stderr, "self-test: expected MAC failure\n");
            tk_free(&tk);
            return 1;
        }
    }

    printf("self-test OK\n");
    _tk_dump(tk);
    tk_free(&tk);
    return 0;
}

int main(int argc, char **argv)
{
    AACS_TKF *tk;
    uint8_t *data = NULL;
    size_t size;
    uint8_t vuk[16];

    if (argc == 1) {
        return _self_test();
    }

    if (argc != 3) {
        fprintf(stderr, "usage: %s\n", argv[0]);
        fprintf(stderr, "       %s <VTKF*.AACS> <VUK-hex-32>\n", argv[0]);
        return 1;
    }

    if (!crypto_init()) {
        fprintf(stderr, "crypto_init failed\n");
        return 1;
    }

    if (!hexstring_to_hex_array(vuk, 16, argv[2])) {
        fprintf(stderr, "invalid VUK\n");
        return 1;
    }

    size = _read_file(argv[1], 16, AACS_TKF_LEN + 16, &data);
    if (size != AACS_TKF_LEN) {
        fprintf(stderr, "expected %d-byte title key file, got %zu\n", AACS_TKF_LEN, size);
        free(data);
        return 1;
    }

    tk = tk_parse(data, size, vuk);
    free(data);
    memset(vuk, 0, sizeof(vuk));

    if (!tk) {
        fprintf(stderr, "Parsing failed\n");
        return 1;
    }

    _tk_dump(tk);
    tk_free(&tk);
    return 0;
}
