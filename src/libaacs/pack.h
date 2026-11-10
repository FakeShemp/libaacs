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

#ifndef AACS_PACK_H_
#define AACS_PACK_H_

#include "util/attributes.h"

#include <stddef.h>
#include <stdint.h>

#define AACS_PACK_LEN       2048
#define AACS_PACK_CLEAR_LEN 128

typedef enum {
    AACS_PACK_CLEAR = 0,
    AACS_PACK_NAV,
    AACS_PACK_SCRAMBLED,
    AACS_PACK_HIGHLIGHT,
} aacs_pack_kind;

/*
 * Classify one EVOB pack.
 *
 * If the pack is a navigation pack and cpi_out is non-NULL, the 16-byte CPI
 * from the GCI packet is copied there when present. Returns 1 via *cpi_found
 * when a CPI was extracted (cpi_found may be NULL).
 */
BD_PRIVATE aacs_pack_kind pack_classify(const uint8_t *buf, size_t len,
                                        uint8_t *cpi_out, int *cpi_found);

/*
 * Title-key slot from CPI (KEY_VF / TITLE_KEY_PTR).
 *
 * Returns:
 *   >0  1-based VTKF slot
 *    0  unencrypted (KEY_VF 00)
 *   -1  segment/sequence key or invalid
 */
BD_PRIVATE int pack_cpi_title_slot(const uint8_t *cpi);

/*
 * Decrypt one scrambled/highlight pack in place with title key kt and CPI.
 * Returns 1 on success, 0 on error.
 */
BD_PRIVATE int pack_decrypt(uint8_t *buf, const uint8_t *kt, const uint8_t *cpi);

/*
 * Structural check that a pack looks like plaintext after decryption.
 * Returns 1 if OK, 0 if still scrambled/corrupt, -1 if nothing to test.
 */
BD_PRIVATE int pack_payload_ok(const uint8_t *buf);

#endif /* AACS_PACK_H_ */
