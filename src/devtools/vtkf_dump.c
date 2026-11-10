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
#include "libaacs/pack.h"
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

static int _cbc_encrypt_aacs(const uint8_t *key, uint8_t *data, size_t len)
{
    static const uint8_t iv0[16] = {
        0x0b, 0xa0, 0xf8, 0xdd, 0xfe, 0xa6, 0x1f, 0xb3,
        0xd8, 0xdf, 0x9f, 0x56, 0x6a, 0x05, 0x0f, 0x78
    };
    uint8_t prev[16];
    size_t i, j;

    if (len % 16) {
        return 0;
    }

    memcpy(prev, iv0, 16);
    for (i = 0; i < len; i += 16) {
        for (j = 0; j < 16; j++) {
            data[i + j] ^= prev[j];
        }
        if (crypto_aes128e(key, data + i, data + i)) {
            return 0;
        }
        memcpy(prev, data + i, 16);
    }
    return 1;
}

static int _fake_scrambled_pack(const uint8_t *kt, const uint8_t *cpi,
                                uint8_t *plain, uint8_t *scrambled)
{
    uint8_t d[16], kc[16];
    const int s2 = 128;

    memset(plain, 0, AACS_PACK_LEN);
    plain[0] = 0x00; plain[1] = 0x00; plain[2] = 0x01; plain[3] = 0xBA;
    plain[4] = 0x44;
    plain[13] = 0x00;

    /* video PES header in the clear region */
    plain[14] = 0x00; plain[15] = 0x00; plain[16] = 0x01; plain[17] = 0xE0;
    plain[18] = 0x00; plain[19] = 108;
    plain[20] = 0x80;

    /* private stream with Dolby Digital past the clear header */
    plain[s2] = 0x00; plain[s2 + 1] = 0x00; plain[s2 + 2] = 0x01; plain[s2 + 3] = 0xBD;
    plain[s2 + 4] = (uint8_t)(((AACS_PACK_LEN - s2 - 6) >> 8) & 0xff);
    plain[s2 + 5] = (uint8_t)((AACS_PACK_LEN - s2 - 6) & 0xff);
    plain[s2 + 6] = 0x80;
    plain[s2 + 7] = 0x80;
    plain[s2 + 8] = 0x00;
    plain[s2 + 9] = 0x80; /* Dolby Digital sub-stream */
    plain[s2 + 11] = 0x00;
    plain[s2 + 12] = 0x00;
    plain[s2 + 13] = 16;  /* first AU pointer */
    plain[s2 + 9 + 3 + 16] = 0x0B;
    plain[s2 + 9 + 3 + 17] = 0x77;

    memcpy(scrambled, plain, AACS_PACK_LEN);
    scrambled[20] |= 0x30;

    memcpy(d, plain + 84, 4);
    memcpy(d + 4, cpi + 4, 12);
    if (crypto_aes_g(kt, d, kc)) {
        fprintf(stderr, "AES-G failed building test pack\n");
        return 0;
    }
    if (!_cbc_encrypt_aacs(kc, scrambled + AACS_PACK_CLEAR_LEN,
                           AACS_PACK_LEN - AACS_PACK_CLEAR_LEN)) {
        memset(kc, 0, sizeof(kc));
        return 0;
    }
    memset(kc, 0, sizeof(kc));
    return 1;
}

static int _pack_self_test(void)
{
    static const uint8_t kt1[16] = {
        0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
        0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11
    };
    uint8_t cpi[16];
    uint8_t plain[AACS_PACK_LEN];
    uint8_t scrambled[AACS_PACK_LEN];
    uint8_t p[AACS_PACK_LEN];
    uint8_t nav[AACS_PACK_LEN];
    uint8_t nav_cpi[16];
    unsigned i;
    int q;

    memset(cpi, 0, sizeof(cpi));
    cpi[0] = 0x80; /* KEY_VF 10 */
    cpi[1] = 0x00;
    cpi[2] = 0x01; /* TITLE_KEY_PTR = 1 */
    for (i = 4; i < 16; i++) {
        cpi[i] = (uint8_t)(i * 3 + 1);
    }

    if (!_fake_scrambled_pack(kt1, cpi, plain, scrambled)) {
        return 1;
    }

    if (pack_classify(scrambled, AACS_PACK_LEN, NULL, NULL) != AACS_PACK_SCRAMBLED) {
        fprintf(stderr, "pack self-test: expected scrambled\n");
        return 1;
    }
    if (pack_classify(plain, AACS_PACK_LEN, NULL, NULL) != AACS_PACK_CLEAR) {
        fprintf(stderr, "pack self-test: expected clear plaintext\n");
        return 1;
    }
    if (pack_cpi_title_slot(cpi) != 1) {
        fprintf(stderr, "pack self-test: bad title slot\n");
        return 1;
    }

    memcpy(p, scrambled, AACS_PACK_LEN);
    if (!pack_decrypt(p, kt1, cpi)) {
        fprintf(stderr, "pack self-test: decrypt failed\n");
        return 1;
    }
    if (memcmp(p, plain, AACS_PACK_LEN)) {
        fprintf(stderr, "pack self-test: plaintext mismatch\n");
        return 1;
    }
    if (pack_payload_ok(p) != 1) {
        fprintf(stderr, "pack self-test: payload check failed\n");
        return 1;
    }

    /* wrong key leaves a failed payload check */
    {
        uint8_t wrong[16];
        memset(wrong, 0x99, 16);
        memcpy(p, scrambled, AACS_PACK_LEN);
        if (!pack_decrypt(p, wrong, cpi) || pack_payload_ok(p) != 0) {
            fprintf(stderr, "pack self-test: wrong key should fail payload check\n");
            return 1;
        }
    }

    /* navigation pack with CPI in GCI */
    memset(nav, 0, sizeof(nav));
    nav[0] = 0x00; nav[1] = 0x00; nav[2] = 0x01; nav[3] = 0xBA;
    nav[4] = 0x44;
    nav[14] = 0x00; nav[15] = 0x00; nav[16] = 0x01; nav[17] = 0xBB;
    nav[18] = 0x00; nav[19] = 40;
    q = 14 + 6 + 40;
    nav[q] = 0x00; nav[q + 1] = 0x00; nav[q + 2] = 0x01; nav[q + 3] = 0xBF;
    nav[q + 4] = 0x00; nav[q + 5] = 30;
    nav[q + 6] = 0x04;
    memcpy(nav + q + 7 + 12, cpi, 16);

    {
        int found = 0;
        if (pack_classify(nav, AACS_PACK_LEN, nav_cpi, &found) != AACS_PACK_NAV || !found) {
            fprintf(stderr, "pack self-test: expected nav with CPI\n");
            return 1;
        }
    }
    if (memcmp(nav_cpi, cpi, 16)) {
        fprintf(stderr, "pack self-test: nav CPI mismatch\n");
        return 1;
    }

    printf("pack self-test OK\n");
    return 0;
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

    printf("title key self-test OK\n");
    _tk_dump(tk);
    tk_free(&tk);

    return _pack_self_test();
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
