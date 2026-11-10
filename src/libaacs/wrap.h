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

#ifndef AACS_WRAP_H_
#define AACS_WRAP_H_

#include "util/attributes.h"

#include "title_key.h"

#include <stddef.h>
#include <stdint.h>

#define AACS_WRAP_HEADER_LEN 283
#define AACS_WRAP_NAME_LEN   272
#define AACS_WRAP_NAME_OFF   11

/*
 * True if buf is an AACS wrapper whose name field is still ciphertext
 * (does not already look like a clear "...AACS" name).
 */
BD_PRIVATE int wrap_encrypted(const uint8_t *buf, size_t len);

/*
 * Decrypt one AACS-wrapped entry in place with keys from tkf.
 * Returns 1 on success, 0 if not wrapped under this title key file.
 */
BD_PRIVATE int wrap_decrypt(uint8_t *buf, size_t len, const AACS_TKF *tkf);

/*
 * Decrypt a whole disc file buffer in place: a single wrapper, or every
 * encrypted entry of an HDDVDACA archive. Tries each of the n title key files.
 *
 * Returns 1 if the buffer needed no decryption or was fully decrypted,
 * 0 if encrypted content remains that no key could open.
 */
BD_PRIVATE int wrap_decrypt_buffer(uint8_t *buf, size_t len,
                                   AACS_TKF * const *tkfs, unsigned n);

#endif /* AACS_WRAP_H_ */
