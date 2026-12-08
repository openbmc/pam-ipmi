/*
// Copyright (c) 2026 OpenBMC contributors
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

/*
 * On-disk format compatibility test.
 *
 * This test deliberately uses only the module's public entry point,
 * update_pass_special_file(), so that it keeps its meaning across
 * refactors of the module internals. It proves two things:
 *
 *   1. The shipped ipmi_pass_{32,64} fixture, which is what gets
 *      installed as /etc/ipmi_pass, is still readable. The fixture is an
 *      exact-fit file (every metadata field sums to exactly the file
 *      size), so it also pins the boundary case of any bounds checking.
 *
 *   2. The module can read back what it wrote. A second update of the
 *      same file has to decrypt and MAC-verify the output of the first,
 *      so a format or crypto regression fails here.
 */

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <security/pam_appl.h>
#include <security/pam_modules.h>

#include "testutil.h"

int update_pass_special_file(const pam_handle_t *pamh, const char *keyfilename,
			     const char *filename, const char *forwho,
			     const char *towhat);

/* Override Linux-PAM's pam_syslog so the test stays hermetic and quiet. */
void pam_syslog(const pam_handle_t *pamh, int priority, const char *fmt, ...)
{
	va_list ap;
	(void)pamh;
	(void)priority;
	va_start(ap, fmt);
	fprintf(stderr, "    module: ");
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, "\n");
	va_end(ap);
}

static char tmpdir[256];
static char passfile[512];
static char keyfile[512];

static int copy_file(const char *from, const char *to)
{
	char buf[4096];
	size_t n;
	FILE *in = fopen(from, "rb");
	FILE *out;

	if (in == NULL) {
		fprintf(stderr, "cannot open %s\n", from);
		return -1;
	}
	out = fopen(to, "wb");
	if (out == NULL) {
		fprintf(stderr, "cannot create %s\n", to);
		fclose(in);
		return -1;
	}
	while ((n = fread(buf, 1, sizeof(buf), in)) > 0) {
		if (fwrite(buf, 1, n, out) != n) {
			fclose(in);
			fclose(out);
			return -1;
		}
	}
	fclose(in);
	if (fclose(out)) {
		return -1;
	}
	return 0;
}

static long file_size(const char *path)
{
	struct stat st;

	if (stat(path, &st) == -1) {
		return -1;
	}
	return (long)st.st_size;
}

static int has_signature(const char *path)
{
	char sig[10] = { 0 };
	FILE *f = fopen(path, "rb");
	size_t n;

	if (f == NULL) {
		return 0;
	}
	n = fread(sig, 1, sizeof(sig), f);
	fclose(f);
	return n == sizeof(sig) && memcmp(sig, "=OPENBMC=", sizeof(sig)) == 0;
}

static void cleanup(void)
{
	unlink(passfile);
	unlink(keyfile);
	rmdir(tmpdir);
}

int main(int argc, char **argv)
{
	const char *srcdir;
	char fixture[512];
	long size_after_add;
	int rc;

	if (argc < 2) {
		fprintf(stderr, "usage: %s <source-dir>\n", argv[0]);
		return 1;
	}
	srcdir = argv[1];

	/*
	 * The metadata struct is size_t based, so the fixture is
	 * word-size specific. Pick the same one meson installs.
	 */
	snprintf(fixture, sizeof(fixture), "%s/ipmi_pass_%zu", srcdir,
		 sizeof(void *) * 8);

	snprintf(tmpdir, sizeof(tmpdir), "/tmp/pam-ipmi-test-%d",
		 (int)getpid());
	if (mkdir(tmpdir, 0700) == -1) {
		fprintf(stderr, "cannot create %s\n", tmpdir);
		return 1;
	}
	snprintf(passfile, sizeof(passfile), "%s/ipmi_pass", tmpdir);
	snprintf(keyfile, sizeof(keyfile), "%s/key_file", tmpdir);

	{
		char keysrc[512];
		snprintf(keysrc, sizeof(keysrc), "%s/key_file", srcdir);
		if (copy_file(fixture, passfile) ||
		    copy_file(keysrc, keyfile)) {
			cleanup();
			return 1;
		}
	}

	CHECK(has_signature(passfile), "fixture %s lacks the signature",
	      fixture);
	CHECK_EQ_INT(file_size(passfile), 56 + 64 + 16 + 13 + 3 + 32,
		     "fixture is not the expected exact-fit size");

	/*
	 * 1. Read the shipped fixture and add a user to it. This fails if
	 *    the installed /etc/ipmi_pass can no longer be parsed.
	 */
	rc = update_pass_special_file(NULL, keyfile, passfile, "testuser",
				      "testpassword");
	CHECK_EQ_INT(rc, PAM_SUCCESS, "adding a user to the shipped fixture");
	if (rc != PAM_SUCCESS) {
		cleanup();
		return test_report("compat");
	}
	CHECK(has_signature(passfile), "output lost the signature");
	size_after_add = file_size(passfile);
	CHECK(size_after_add > 0, "output file is missing");

	/*
	 * 2. Update that same user again. This decrypts and MAC-verifies
	 *    the file written by step 1, so the module has to be able to
	 *    read back its own output.
	 */
	rc = update_pass_special_file(NULL, keyfile, passfile, "testuser",
				      "anotherpassword12345");
	CHECK_EQ_INT(rc, PAM_SUCCESS, "re-reading the module's own output");

	/* 3. Add a second user, then update the original fixture user. */
	rc = update_pass_special_file(NULL, keyfile, passfile, "seconduser",
				      "secondpass");
	CHECK_EQ_INT(rc, PAM_SUCCESS, "adding a second user");
	rc = update_pass_special_file(NULL, keyfile, passfile, "root",
				      "0penBmc1");
	CHECK_EQ_INT(rc, PAM_SUCCESS, "updating the fixture's own user");

	CHECK(file_size(passfile) > size_after_add,
	      "file did not grow after adding a second user");

	/*
	 * 4. A missing password file is the first-boot case: the module
	 *    creates one. It chowns the new file to 0:0 when there is no
	 *    original to copy ownership from, so this needs privileges.
	 */
	if (geteuid() == 0) {
		unlink(passfile);
		rc = update_pass_special_file(NULL, keyfile, passfile, "root",
					      "0penBmc");
		CHECK_EQ_INT(rc, PAM_SUCCESS, "creating a new password file");
		CHECK(has_signature(passfile), "new file lacks the signature");
		rc = update_pass_special_file(NULL, keyfile, passfile, "root",
					      "0penBmc2");
		CHECK_EQ_INT(rc, PAM_SUCCESS,
			     "updating a freshly created file");
	} else {
		fprintf(stderr,
			"    (skipping new-file cases: not running as root)\n");
	}

	cleanup();
	return test_report("compat");
}
