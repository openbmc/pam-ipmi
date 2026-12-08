/*
// Copyright (c) 2018 Intel Corporation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
*/

#ifndef PAM_IPMISAVE_PWFILE_H
#define PAM_IPMISAVE_PWFILE_H

#include <stddef.h>

#define META_PASSWD_SIG "=OPENBMC="

/*
 * An /etc/ipmi_pass file holds one metapassstruct, immediately followed
 * by the hash, the IV, the encrypted data with its padding, and the MAC.
 * Decrypted, the data holds one <user name>:<password> pair per line.
 */
typedef struct metapassstruct {
	char signature[10];
	unsigned char reserved[2];
	size_t hashsize;
	size_t ivsize;
	size_t datasize;
	size_t padsize;
	size_t macsize;
} metapassstruct;

/*
 * An upper bound on a sane password file. The real thing is a couple of
 * hundred bytes; this exists so that every length taken from the file is
 * known to fit in the int parameters of the OpenSSL EVP interface, which
 * removes the need to range check the individual metadata fields against
 * INT_MAX further down.
 */
#define PWFILE_MAX_SIZE (1024u * 1024u)

enum pwfile_err {
	PWF_OK = 0,
	PWF_SHORT,    /* file is smaller than the metadata header */
	PWF_TOOBIG,   /* file exceeds PWFILE_MAX_SIZE */
	PWF_SIG,      /* signature does not match META_PASSWD_SIG */
	PWF_HASHSIZE, /* a metadata field runs past the end of the file */
	PWF_IVSIZE,
	PWF_DATASIZE,
	PWF_PADSIZE,
	PWF_MACSIZE,
	PWF_NOMEM,
};

/* Where each region of a parsed password file lives. */
struct pwfile_layout {
	const unsigned char *hash;
	size_t hashsize;
	const unsigned char *iv;
	size_t ivsize;
	const unsigned char *data; /* datasize + padsize bytes of ciphertext */
	size_t datasize;
	size_t padsize;
	const unsigned char *mac;
	size_t macsize;
};

/**
 * @brief locate and bounds check the regions of a password file
 *
 * Pure function: no I/O, no crypto, no allocation. Every pointer it
 * returns is guaranteed to lie within [buf, buf + len), so callers can
 * hand the regions to OpenSSL without further checking.
 *
 * @param[in] buf - the whole file contents
 * @param[in] len - size of buf in bytes
 * @param[out] out - filled in on success, untouched otherwise
 * @return PWF_OK, or the reason the file was rejected
 */
enum pwfile_err parse_pwfile(const unsigned char *buf, size_t len,
			     struct pwfile_layout *out);

/**
 * @brief a human readable form of a pwfile_err, for logging
 */
const char *pwfile_err_str(enum pwfile_err err);

/**
 * @brief build the new plaintext from the old one
 *
 * Pure function: no I/O, no crypto. Copies every <user>:<password> line
 * from old to a freshly allocated buffer, replacing the password of
 * every line belonging to forwho, and appending forwho:towhat if no such
 * line was present. The result is sized exactly, so no line can be
 * truncated.
 *
 * @param[in] old - the old plaintext, may be NULL when there is none
 * @param[in] oldlen - size of old in bytes
 * @param[in] forwho - the user whose password is being set
 * @param[in] towhat - the new password
 * @param[out] np - the new plaintext. The caller must cleanse and free
 *                  it. NUL terminated, though nplen excludes the NUL.
 * @param[out] nplen - size of the new plaintext, excluding the NUL
 * @return PWF_OK or PWF_NOMEM
 */
enum pwfile_err merge_user_entry(const char *old, size_t oldlen,
				 const char *forwho, const char *towhat,
				 unsigned char **np, size_t *nplen);

#endif /* PAM_IPMISAVE_PWFILE_H */
