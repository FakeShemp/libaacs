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

#ifndef AACS_TITLE_KEY_H_
#define AACS_TITLE_KEY_H_

#include "util/attributes.h"

#include <stddef.h>
#include <stdint.h>

#define AACS_TKF_LEN       2480
#define AACS_TKF_SLOTS     64
#define AACS_TKF_MAC_OFF   0x9A0
#define AACS_TKF_ENTRY_OFF 0x80
#define AACS_TKF_ENTRY_LEN 36

typedef struct aacs_tkf AACS_TKF;

struct aacs_tkf {
    char     playlist[13]; /* associated playlist name, NUL-terminated */
    uint8_t  disc_id[20];  /* SHA-1 of the whole title key file */
    unsigned num_keys;     /* number of occupied slots */

    /* decrypted title keys; slots are 1-based (index 0 unused) */
    uint8_t  present[AACS_TKF_SLOTS + 1];
    uint8_t  key[AACS_TKF_SLOTS + 1][16];
};

/*
 * Parse a video title key file (VTKF*.AACS).
 *
 * data must be AACS_TKF_LEN bytes. vuk is the volume unique key used to
 * verify the file MAC and decrypt occupied title-key slots.
 *
 * Returns NULL if the file is not a video title key file, the MAC does not
 * match, or decryption fails.
 */
BD_PRIVATE AACS_TKF *tk_parse(const void *data, size_t len, const uint8_t *vuk);
BD_PRIVATE void      tk_free(AACS_TKF **);

#endif /* AACS_TITLE_KEY_H_ */
