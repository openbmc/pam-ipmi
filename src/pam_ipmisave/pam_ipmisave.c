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

#include "pwfile.h"

#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <syslog.h>
#include <unistd.h>

#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <security/pam_modutil.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

/*
 * This module is intended to save password of  special group user
 *
 */

#define MAX_SPEC_GRP_PASS_LENGTH 20
#define MAX_SPEC_GRP_USER_LENGTH 16
#define MAX_KEY_SIZE		 8
#define DEFAULT_SPEC_PASS_FILE	 "/etc/ipmi_pass"

/*
 * Wipe and release a buffer that held plaintext passwords or key
 * material. NULL safe, and clears the caller's pointer so that the
 * single cleanup path at the end of update_pass_special_file() can run
 * unconditionally whether or not the buffer was handed on.
 */
static void cleanse_free(unsigned char **buf, size_t len)
{
	if (*buf != NULL) {
		OPENSSL_cleanse(*buf, len);
		free(*buf);
		*buf = NULL;
	}
}

/**
 * @brief to acquire lock for atomic operation
 * Internally uses lckpwdf to acquire the lock. Tries to acquire the lock
 * using lckpwdf() in interval of 1ms, with maximum of 100 attempts.
 *
 * @return PAM_SUCCESS for success / PAM_AUTHTOK_LOCK_BUSY for failure
 */
int lock_pwdf(void)
{
	int i;
	int retval;

	i = 0;
	while ((retval = lckpwdf()) != 0 && i < 100) {
		usleep(1000);
		i++;
	}
	if (retval != 0) {
		return PAM_AUTHTOK_LOCK_BUSY;
	}
	return PAM_SUCCESS;
}

/**
 * @brief unlock the acquired lock
 * Internally uses ulckpwdf to release the lock
 */
void unlock_pwdf(void)
{
	ulckpwdf();
}

/**
 * @brief to get argument value of option
 * Function to get the value of argument options.
 *
 * @param[in] pamh - pam handle
 * @param[in] option - argument option to which value has to returned
 * @param[in] argc - argument count
 * @param[in] argv - array of arguments
 */
static const char *get_option(const pam_handle_t *pamh, const char *option,
			      int argc, const char **argv)
{
	if (!pamh) {
		return NULL;
	}

	int i;
	size_t len;

	len = strlen(option);

	for (i = 0; i < argc; ++i) {
		if (strncmp(option, argv[i], len) == 0) {
			if (argv[i][len] == '=') {
				return &argv[i][len + 1];
			}
		}
	}
	return NULL;
}

/**
 * @brief encrypt or decrypt function
 * Function which will do the encryption or decryption of the data.
 *
 * @param[in] pamh - pam handle.
 * @param[in] isencrypt - encrypt or decrypt option.
 * @param[in] cipher - EVP_CIPHER to be used
 * @param[in] key - key which has to be used in EVP_CIPHER api's.
 * @param[in] keylen - Length of the key.
 * @param[in] iv - Initialization vector data, used along with key
 * @param[in] ivlen - Length of IV.
 * @param[in] inbytes - buffer which has to be encrypted or decrypted.
 * @param[in] inbyteslen - length of input buffer.
 * @param[in] outbytes - buffer to store decrypted or encrypted data.
 * @param[in] outbyteslen - length of output buffer
 * @param[in/out] mac - checksum to cross verify. Will be verified for decrypt
 * and returns for encrypt.
 * @param[in/out] maclen - length of checksum
 * @return - 0 for success -1 for failures.
 */
int encrypt_decrypt_data(const pam_handle_t *pamh, int isencrypt,
			 const EVP_CIPHER *cipher, const unsigned char *key,
			 int keylen, const unsigned char *iv, int ivlen,
			 const unsigned char *inbytes, size_t inbyteslen,
			 unsigned char *outbytes, size_t *outbyteslen,
			 unsigned char *mac, unsigned int *maclen)
{
	EVP_CIPHER_CTX *ctx;
	const EVP_MD *digest;
	int outEVPlen = 0;
	int retval = 0;
	size_t outlen = 0;

	if (cipher == NULL || key == NULL || iv == NULL || inbytes == NULL ||
	    outbytes == NULL || outbyteslen == NULL || mac == NULL ||
	    maclen == NULL || inbyteslen == 0 || inbyteslen > INT_MAX ||
	    EVP_CIPHER_key_length(cipher) > keylen ||
	    EVP_CIPHER_iv_length(cipher) > ivlen) {
		pam_syslog(pamh, LOG_DEBUG, "Invalid inputs");
		return -1;
	}

	digest = EVP_sha256();
	if (!isencrypt) {
		unsigned char calmac[EVP_MAX_MD_SIZE];
		unsigned int calmaclen = 0;
		// calculate MAC for the encrypted message.
		if (NULL == HMAC(digest, key, keylen, inbytes, inbyteslen,
				 calmac, &calmaclen)) {
			pam_syslog(pamh, LOG_DEBUG,
				   "Failed to verify authentication %d",
				   retval);
			return -1;
		}
		if (!((calmaclen == *maclen) &&
		      (memcmp(calmac, mac, calmaclen) == 0))) {
			pam_syslog(pamh, LOG_DEBUG,
				   "Authenticated message doesn't match %d, %d",
				   calmaclen, *maclen);
			return -1;
		}
	}

	ctx = EVP_CIPHER_CTX_new();
	if (ctx == NULL) {
		pam_syslog(pamh, LOG_DEBUG, "EVP_CIPHER_CTX_new failed");
		return -1;
	}
	EVP_CIPHER_CTX_set_padding(ctx, 1);

	// Set key & IV
	retval = EVP_CipherInit_ex(ctx, cipher, NULL, key, iv, isencrypt);
	if (!retval) {
		pam_syslog(pamh, LOG_DEBUG, "EVP_CipherInit_ex failed with %d",
			   retval);
		EVP_CIPHER_CTX_free(ctx);
		return -1;
	}
	if ((retval = EVP_CipherUpdate(ctx, outbytes + outlen, &outEVPlen,
				       inbytes, inbyteslen))) {
		outlen += outEVPlen;
		if ((retval = EVP_CipherFinal(ctx, outbytes + outlen,
					      &outEVPlen))) {
			outlen += outEVPlen;
			*outbyteslen = outlen;
		} else {
			pam_syslog(pamh, LOG_DEBUG,
				   "EVP_CipherFinal returns with %d", retval);
			EVP_CIPHER_CTX_free(ctx);
			return -1;
		}
	} else {
		pam_syslog(pamh, LOG_DEBUG, "EVP_CipherUpdate returns with %d",
			   retval);
		EVP_CIPHER_CTX_free(ctx);
		return -1;
	}
	EVP_CIPHER_CTX_free(ctx);

	if (isencrypt) {
		// Create MAC for the encrypted message.
		if (NULL == HMAC(digest, key, keylen, outbytes, *outbyteslen,
				 mac, maclen)) {
			pam_syslog(pamh, LOG_DEBUG,
				   "Failed to create authentication %d",
				   retval);
			return -1;
		}
	}
	return 0;
}

/**
 * @brief get temporary file handle
 * Function to get the temporary file handle, created using mkstemp
 *
 * @param[in] pamh - pam handle.
 * @param[in/out] tempfilename - tempfilename, which will be used in mkstemp.
 * @return - FILE handle for success. NULL for failure
 */
FILE *get_temp_file_handle(const pam_handle_t *pamh, char *const tempfilename)
{
	FILE *tempfile = NULL;
	int fd;
	int oldmask = umask(077);
	fd = mkstemp(tempfilename);
	if (fd == -1) {
		pam_syslog(pamh, LOG_DEBUG, "Error in creating temp file");
		umask(oldmask);
		return NULL;
	}
	pam_syslog(pamh, LOG_DEBUG, "Temporary file name is %s", tempfilename);

	tempfile = fdopen(fd, "w");
	umask(oldmask);
	return tempfile;
}

/**
 * @brief read a whole file into memory
 * A missing file is not an error: it yields an empty buffer and a zeroed
 * stat, which is how a first-boot password file is handled.
 *
 * @param[in] pamh - pam handle.
 * @param[in] filename - file to read
 * @param[out] buf - allocated contents, NULL when the file is absent
 * @param[out] len - size of buf
 * @param[out] st - stat of the file, zeroed when the file is absent
 * @return - 0 for success, -1 for failure
 */
static int read_whole_file(const pam_handle_t *pamh, const char *filename,
			   unsigned char **buf, size_t *len, struct stat *st)
{
	FILE *f;
	size_t size;
	unsigned char *contents;

	*buf = NULL;
	*len = 0;
	memset(st, 0, sizeof(*st));

	f = fopen(filename, "r");
	if (f == NULL) {
		// Not an error: the file is created on first use.
		return 0;
	}
	if (fstat(fileno(f), st) == -1 || st->st_size < 0) {
		pam_syslog(pamh, LOG_DEBUG, "Unable to stat %s", filename);
		fclose(f);
		return -1;
	}
	size = (size_t)st->st_size;
	if (size == 0) {
		fclose(f);
		return 0;
	}
	if (size > PWFILE_MAX_SIZE) {
		pam_syslog(pamh, LOG_DEBUG, "%s is implausibly large (%zu)",
			   filename, size);
		fclose(f);
		return -1;
	}

	contents = malloc(size);
	if (contents == NULL) {
		fclose(f);
		return -1;
	}
	if (fread(contents, 1, size, f) != size) {
		pam_syslog(pamh, LOG_DEBUG, "Failed to read %s", filename);
		free(contents);
		fclose(f);
		return -1;
	}
	fclose(f);

	*buf = contents;
	*len = size;
	return 0;
}

/**
 * @brief read the key seed used to derive the encryption key
 *
 * @param[in] pamh - pam handle.
 * @param[in] keyfilename - file name where the key seed is stored
 * @param[out] keybuff - buffer to fill, cleansed by the caller
 * @param[in] keybuffsize - exact number of bytes expected
 * @return - 0 for success, -1 for failure
 */
static int read_key_file(const pam_handle_t *pamh, const char *keyfilename,
			 unsigned char *keybuff, size_t keybuffsize)
{
	FILE *f = fopen(keyfilename, "r");

	if (f == NULL) {
		pam_syslog(pamh, LOG_DEBUG, "Unable to open key file %s",
			   keyfilename);
		return -1;
	}
	if (fread(keybuff, 1, keybuffsize, f) != keybuffsize) {
		pam_syslog(pamh, LOG_DEBUG, "Key file read failed");
		fclose(f);
		return -1;
	}
	fclose(f);
	return 0;
}

/**
 * @brief verify and decrypt the contents of a password file
 *
 * @param[in] pamh - pam handle.
 * @param[in] keybuff - key seed
 * @param[in] keybuffsize - size of the key seed
 * @param[in] lay - regions of the password file, from parse_pwfile()
 * @param[out] ptext - plaintext, NUL terminated. The caller must cleanse
 *                     and free it.
 * @param[out] ptextlen - length of the plaintext, excluding the NUL
 * @return - 0 for success, -1 for failure
 */
static int decrypt_pwfile(const pam_handle_t *pamh,
			  const unsigned char *keybuff, size_t keybuffsize,
			  const struct pwfile_layout *lay,
			  unsigned char **ptext, size_t *ptextlen)
{
	const EVP_CIPHER *cipher = EVP_aes_128_cbc();
	const EVP_MD *digest = EVP_sha256();
	unsigned char key[EVP_MAX_KEY_LENGTH];
	unsigned char mac[EVP_MAX_MD_SIZE];
	unsigned int keylen = 0;
	unsigned int maclen;
	unsigned char *plain;
	size_t plainsize;
	size_t outlen = 0;
	int rc = -1;

	*ptext = NULL;
	*ptextlen = 0;

	if (lay->macsize > sizeof(mac)) {
		pam_syslog(pamh, LOG_DEBUG, "macsize %zu is out of range",
			   lay->macsize);
		return -1;
	}

	// First get the hashed key to decrypt
	if (NULL == HMAC(digest, keybuff, (int)keybuffsize, lay->hash,
			 lay->hashsize, key, &keylen)) {
		pam_syslog(pamh, LOG_DEBUG, "Failed to generate key");
		return -1;
	}

	/*
	 * Room for the plaintext plus the NUL that strtok_r() needs, and
	 * the extra block EVP_DecryptUpdate() is documented to be able to
	 * write. calloc() so that anything the decryption does not fill
	 * reads as an empty line rather than as uninitialised memory.
	 */
	plainsize = lay->datasize + lay->padsize +
		    (size_t)EVP_CIPHER_block_size(cipher) + 1;
	plain = calloc(1, plainsize);
	if (plain == NULL) {
		OPENSSL_cleanse(key, sizeof(key));
		return -1;
	}

	// Skip decryption if there is no data
	if (lay->datasize != 0) {
		memcpy(mac, lay->mac, lay->macsize);
		maclen = (unsigned int)lay->macsize;
		if (encrypt_decrypt_data(pamh, 0, cipher, key, (int)keylen,
					 lay->iv, (int)lay->ivsize, lay->data,
					 lay->datasize + lay->padsize, plain,
					 &outlen, mac, &maclen) != 0) {
			pam_syslog(pamh, LOG_DEBUG, "Decryption failed");
			goto out;
		}
	}

	// NUL terminate it, before using it in strtok_r().
	plain[lay->datasize] = '\0';
	*ptext = plain;
	*ptextlen = lay->datasize;
	plain = NULL;
	rc = 0;

out:
	if (plain != NULL) {
		OPENSSL_cleanse(plain, plainsize);
		free(plain);
	}
	OPENSSL_cleanse(key, sizeof(key));
	OPENSSL_cleanse(mac, sizeof(mac));
	return rc;
}

/**
 * @brief encrypt the plaintext into a complete password file image
 * Produces the exact bytes to put on disk: metadata header, hash, IV,
 * encrypted data with padding, and MAC.
 *
 * @param[in] pamh - pam handle.
 * @param[in] keybuff - key seed
 * @param[in] keybuffsize - size of the key seed
 * @param[in] ptext - plaintext to encrypt
 * @param[in] ptextlen - length of the plaintext
 * @param[out] image - allocated file image, freed by the caller
 * @param[out] imagelen - number of bytes to write
 * @return - 0 for success, -1 for failure
 */
static int build_pwfile_image(const pam_handle_t *pamh,
			      const unsigned char *keybuff, size_t keybuffsize,
			      const unsigned char *ptext, size_t ptextlen,
			      unsigned char **image, size_t *imagelen)
{
	const EVP_CIPHER *cipher = EVP_aes_128_cbc();
	const EVP_MD *digest = EVP_sha256();
	size_t hashsize = (size_t)EVP_MD_block_size(digest);
	size_t ivsize = (size_t)EVP_CIPHER_iv_length(cipher);
	size_t offhash = sizeof(metapassstruct);
	size_t offiv = offhash + hashsize;
	size_t offdata = offiv + ivsize;
	size_t capacity = offdata + ptextlen +
			  (size_t)EVP_CIPHER_block_size(cipher) +
			  EVP_MAX_MD_SIZE;
	unsigned char key[EVP_MAX_KEY_LENGTH];
	unsigned char mac[EVP_MAX_MD_SIZE];
	unsigned int keylen = 0;
	unsigned int maclen = 0;
	size_t ctextlen = 0;
	metapassstruct *mp;
	unsigned char *buf;
	int rc = -1;

	*image = NULL;
	*imagelen = 0;

	buf = malloc(capacity);
	if (buf == NULL) {
		pam_syslog(pamh, LOG_DEBUG, "Ctext buffer failed, bailing out");
		return -1;
	}

	if (RAND_bytes(buf + offhash, (int)hashsize) != 1) {
		pam_syslog(pamh, LOG_DEBUG,
			   "Hash generation failed, bailing out");
		goto out;
	}
	if (RAND_bytes(buf + offiv, (int)ivsize) != 1) {
		pam_syslog(pamh, LOG_DEBUG,
			   "IV generation failed, bailing out");
		goto out;
	}

	// Generate hash key, which will be used for encryption.
	if (NULL == HMAC(digest, keybuff, (int)keybuffsize, buf + offhash,
			 hashsize, key, &keylen)) {
		pam_syslog(pamh, LOG_DEBUG,
			   "Key generation failed, bailing out");
		goto out;
	}

	// Do the encryption, straight into the image.
	if (encrypt_decrypt_data(pamh, 1, cipher, key, (int)keylen, buf + offiv,
				 (int)ivsize, ptext, ptextlen, buf + offdata,
				 &ctextlen, mac, &maclen) != 0) {
		pam_syslog(pamh, LOG_DEBUG, "Encryption failed");
		goto out;
	}
	if (ctextlen < ptextlen || maclen > EVP_MAX_MD_SIZE ||
	    offdata + ctextlen + maclen > capacity) {
		// Cannot happen; checked because the next memcpy trusts it.
		pam_syslog(pamh, LOG_DEBUG, "Unexpected ciphertext size");
		goto out;
	}
	memcpy(buf + offdata + ctextlen, mac, maclen);

	// Fill in the metadata header the regions were laid out for.
	mp = (metapassstruct *)buf;
	memset(mp, 0, sizeof(*mp));
	memcpy(mp->signature, META_PASSWD_SIG, sizeof(META_PASSWD_SIG));
	mp->hashsize = hashsize;
	mp->ivsize = ivsize;
	mp->datasize = ptextlen;
	mp->padsize = ctextlen - ptextlen;
	mp->macsize = maclen;

	*image = buf;
	*imagelen = offdata + ctextlen + maclen;
	buf = NULL;
	rc = 0;

out:
	free(buf);
	OPENSSL_cleanse(key, sizeof(key));
	OPENSSL_cleanse(mac, sizeof(mac));
	return rc;
}

/**
 * @brief write a password file image, replacing the old one atomically
 * Writes to a temporary file in the same directory, then renames it over
 * the original. Nothing is left behind on failure.
 *
 * @param[in] pamh - pam handle.
 * @param[in] filename - special password file name
 * @param[in] st - stat of the original file, for ownership
 * @param[in] image - bytes to write
 * @param[in] imagelen - number of bytes to write
 * @return - 0 for success, -1 for failure
 */
static int write_file_atomic(const pam_handle_t *pamh, const char *filename,
			     const struct stat *st, const unsigned char *image,
			     size_t imagelen)
{
	char tempfilename[1024];
	char dirname[1024];
	char *slash;
	FILE *f;
	int dirfd;

	// verify the tempfilename buffer is enough to hold
	// filename_XXXXXX (+1 for null).
	if (strlen(filename) >
	    (sizeof(tempfilename) - strlen("__XXXXXX") - 1)) {
		pam_syslog(pamh, LOG_DEBUG, "Not enough buffer, bailing out");
		return -1;
	}
	snprintf(tempfilename, sizeof(tempfilename), "%s__XXXXXX", filename);
	f = get_temp_file_handle(pamh, tempfilename);
	if (f == NULL) {
		return -1;
	}

	// Inherit the original's ownership, but force the permissions.
	if ((fchown(fileno(f), st->st_uid, st->st_gid) == -1) ||
	    (fchmod(fileno(f), S_IWUSR | S_IRUSR) == -1)) {
		pam_syslog(pamh, LOG_DEBUG, "Failed to set temp file mode");
		goto fail;
	}

	if (fwrite(image, 1, imagelen, f) != imagelen) {
		pam_syslog(pamh, LOG_DEBUG, "Error in writing password file");
		goto fail;
	}
	if (fflush(f) || fsync(fileno(f))) {
		pam_syslog(
			pamh, LOG_DEBUG,
			"fflush or fsync error writing entries to special file: %s",
			tempfilename);
		goto fail;
	}
	if (fclose(f)) {
		pam_syslog(pamh, LOG_DEBUG,
			   "fclose error writing entries to special file: %s",
			   tempfilename);
		f = NULL;
		goto fail;
	}

	if (rename(tempfilename, filename)) {
		pam_syslog(pamh, LOG_DEBUG, "Failed to rename %s to %s",
			   tempfilename, filename);
		f = NULL;
		goto fail;
	}

	/*
	 * rename() is atomic, but the new directory entry is not durable
	 * until the directory itself is synced.
	 */
	snprintf(dirname, sizeof(dirname), "%s", filename);
	slash = strrchr(dirname, '/');
	if (slash == NULL) {
		dirname[0] = '.';
		dirname[1] = '\0';
	} else if (slash == dirname) {
		dirname[1] = '\0';
	} else {
		*slash = '\0';
	}
	dirfd = open(dirname, O_RDONLY | O_DIRECTORY);
	if (dirfd >= 0) {
		fsync(dirfd);
		close(dirfd);
	}

	return 0;

fail:
	if (f != NULL) {
		fclose(f);
	}
	unlink(tempfilename);
	return -1;
}

/**
 * @brief updates special password file
 * Function to update the special password file. Stores the password against
 * username in encrypted form along with meta data
 *
 * The update runs as a pipeline, and each stage releases what it consumed
 * as soon as it has handed its result on, so at most one heap buffer is
 * live at a time:
 *
 *   read file -> parse+decrypt -> merge entry -> encrypt -> write+rename
 *
 * @param[in] pamh - pam handle.
 * @param[in] keyfilename - file name where key seed is stored.
 * @param[in] filename - special password file name
 * @param[in] forwho - name of the user
 * @param[in] towhat - password that has to stored in encrypted form
 * @return - PAM_SUCCESS for success or PAM_AUTHTOK_ERR for failure
 */
int update_pass_special_file(const pam_handle_t *pamh, const char *keyfilename,
			     const char *filename, const char *forwho,
			     const char *towhat)
{
	unsigned char keybuff[MAX_KEY_SIZE] = { 0 };
	unsigned char *filebuf = NULL;
	unsigned char *optext = NULL;
	unsigned char *nptext = NULL;
	unsigned char *image = NULL;
	size_t filelen = 0, optextlen = 0, nptextlen = 0, imagelen = 0;
	struct pwfile_layout lay;
	enum pwfile_err perr;
	struct stat st;
	int rc = PAM_AUTHTOK_ERR;

	if (keyfilename == NULL || filename == NULL || forwho == NULL ||
	    towhat == NULL) {
		pam_syslog(pamh, LOG_DEBUG, "Invalid inputs");
		return PAM_AUTHTOK_ERR;
	}

	if (read_key_file(pamh, keyfilename, keybuff, sizeof(keybuff)) != 0) {
		goto out;
	}

	// Step 1: Read the existing special password file, if there is one.
	if (read_whole_file(pamh, filename, &filebuf, &filelen, &st) != 0) {
		goto out;
	}

	// Step 2: Validate the metadata and decrypt the data.
	if (filelen != 0) {
		perr = parse_pwfile(filebuf, filelen, &lay);
		if (perr != PWF_OK) {
			pam_syslog(pamh, LOG_DEBUG, "%s: %s", filename,
				   pwfile_err_str(perr));
			goto out;
		}
		if (decrypt_pwfile(pamh, keybuff, sizeof(keybuff), &lay,
				   &optext, &optextlen) != 0) {
			goto out;
		}
	}
	free(filebuf);
	filebuf = NULL;

	// Step 3: Update the user's password, or add the user.
	if (merge_user_entry((const char *)optext, optextlen, forwho, towhat,
			     &nptext, &nptextlen) != PWF_OK) {
		pam_syslog(pamh, LOG_DEBUG, "Failed to build password data");
		goto out;
	}
	cleanse_free(&optext, optextlen);

	// Step 4: Encrypt the result.
	if (build_pwfile_image(pamh, keybuff, sizeof(keybuff), nptext,
			       nptextlen, &image, &imagelen) != 0) {
		goto out;
	}
	cleanse_free(&nptext, nptextlen);

	// Step 5 & 6: Write it out and rename it over the original.
	if (write_file_atomic(pamh, filename, &st, image, imagelen) != 0) {
		goto out;
	}

	pam_syslog(pamh, LOG_DEBUG, "password changed for %s in special file",
		   forwho);
	rc = PAM_SUCCESS;

out:
	free(filebuf);
	cleanse_free(&optext, optextlen);
	cleanse_free(&nptext, nptextlen);
	free(image);
	OPENSSL_cleanse(keybuff, sizeof(keybuff));
	return rc;
}

/* Password Management API's */

/**
 * @brief pam_sm_chauthtok API
 * Function which will be called for pam_chauthtok() calls.
 *
 * @param[in] pamh - pam handle
 * @param[in] flags - pam calls related flags
 * @param[in] argc - argument counts / options
 * @param[in] argv - array of arguments / options
 * @return - PAM_SUCCESS for success, others for failure
 */
int pam_sm_chauthtok(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	int retval = -1;
	const void *item = NULL;
	const char *user = NULL;
	const char *pass_new = NULL, *pass_old = NULL;
	const char *spec_grp_name =
		get_option(pamh, "spec_grp_name", argc, argv);
	const char *spec_pass_file =
		get_option(pamh, "spec_pass_file", argc, argv);
	const char *key_file = get_option(pamh, "key_file", argc, argv);

	if (spec_grp_name == NULL || key_file == NULL) {
		return PAM_IGNORE;
	}
	if (flags & PAM_PRELIM_CHECK) {
		// send success to verify other stacked modules prelim check.
		return PAM_SUCCESS;
	}

	retval = pam_get_user(pamh, &user, NULL);
	if (retval != PAM_SUCCESS) {
		return retval;
	}

	// get  already read password by the stacked pam module
	// Note: If there are no previous stacked pam module which read
	// the new password, then return with AUTHTOK_ERR

	retval = pam_get_item(pamh, PAM_AUTHTOK, &item);
	if (retval != PAM_SUCCESS || item == NULL) {
		return PAM_AUTHTOK_ERR;
	}
	pass_new = item;

	struct group *grp;
	int spec_grp_usr = 0;
	// Verify whether the user belongs to special group.
	grp = pam_modutil_getgrnam(pamh, spec_grp_name);
	if (grp != NULL) {
		while (*(grp->gr_mem) != NULL) {
			if (strcmp(user, *grp->gr_mem) == 0) {
				spec_grp_usr = 1;
				break;
			}
			(grp->gr_mem)++;
		}
	}

	pam_syslog(pamh, LOG_DEBUG, "User belongs to special grp: %x",
		   spec_grp_usr);

	if (spec_grp_usr) {
		// verify the new password is acceptable.
		size_t pass_len = strlen(pass_new);
		size_t user_len = strlen(user);
		if (pass_len > MAX_SPEC_GRP_PASS_LENGTH ||
		    user_len > MAX_SPEC_GRP_USER_LENGTH) {
			pam_syslog(pamh, LOG_ERR,
				   "Password length (%zu) / User name length "
				   "(%zu) is not acceptable for IPMI",
				   pass_len, user_len);
			pass_new = pass_old = NULL;
			return PAM_AUTHTOK_ERR;
		}
		if (spec_pass_file == NULL) {
			spec_pass_file = DEFAULT_SPEC_PASS_FILE;
			pam_syslog(
				pamh, LOG_ERR,
				"Using default special password file name :%s",
				spec_pass_file);
		}
		if ((retval = lock_pwdf())) {
			pam_syslog(pamh, LOG_ERR,
				   "Failed to lock the passwd file");
			return retval;
		}
		retval = update_pass_special_file(
			pamh, key_file, spec_pass_file, user, pass_new);
		unlock_pwdf();
		return retval;
	}

	return PAM_SUCCESS;
}

/* end of module definition */
