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
 * Unit tests for the pure password file helpers. No files, no crypto,
 * no privileges needed.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pwfile.h"
#include "testutil.h"

#define HDR sizeof(metapassstruct)

static unsigned char buf[4096];

/* Lay down a header with the given field values. Returns the file size
 * those fields describe. */
static size_t build(size_t hash, size_t iv, size_t data, size_t pad, size_t mac)
{
	metapassstruct mp;

	memset(&mp, 0, sizeof(mp));
	memcpy(mp.signature, META_PASSWD_SIG, sizeof(META_PASSWD_SIG));
	mp.hashsize = hash;
	mp.ivsize = iv;
	mp.datasize = data;
	mp.padsize = pad;
	mp.macsize = mac;
	memset(buf, 0xAA, sizeof(buf));
	memcpy(buf, &mp, sizeof(mp));
	return HDR + hash + iv + data + pad + mac;
}

static void test_parse_valid(void)
{
	/* The same shape as the shipped ipmi_pass_64 fixture. */
	size_t len = build(64, 16, 13, 3, 32);
	struct pwfile_layout l;

	CHECK_EQ_INT(parse_pwfile(buf, len, &l), PWF_OK, "exact fit file");
	CHECK(l.hash == buf + HDR, "hash offset");
	CHECK(l.iv == buf + HDR + 64, "iv offset");
	CHECK(l.data == buf + HDR + 64 + 16, "data offset");
	CHECK(l.mac == buf + HDR + 64 + 16 + 13 + 3, "mac offset");
	CHECK_EQ_INT(l.hashsize, 64, "hashsize");
	CHECK_EQ_INT(l.ivsize, 16, "ivsize");
	CHECK_EQ_INT(l.datasize, 13, "datasize");
	CHECK_EQ_INT(l.padsize, 3, "padsize");
	CHECK_EQ_INT(l.macsize, 32, "macsize");
	CHECK_EQ_INT(l.mac + l.macsize - buf, (long long)len,
		     "regions cover the file exactly");

	/* A header with no payload at all is still well formed. */
	len = build(0, 0, 0, 0, 0);
	CHECK_EQ_INT(parse_pwfile(buf, len, &l), PWF_OK, "header only file");
}

static void test_parse_rejects(void)
{
	size_t len = build(64, 16, 13, 3, 32);
	struct pwfile_layout l;

	CHECK_EQ_INT(parse_pwfile(NULL, len, &l), PWF_SHORT, "NULL buffer");
	CHECK_EQ_INT(parse_pwfile(buf, 0, &l), PWF_SHORT, "zero length");
	CHECK_EQ_INT(parse_pwfile(buf, HDR - 1, &l), PWF_SHORT,
		     "one byte short of the header");
	CHECK_EQ_INT(parse_pwfile(buf, PWFILE_MAX_SIZE + 1, &l), PWF_TOOBIG,
		     "oversized file");

	buf[0] = 'X';
	CHECK_EQ_INT(parse_pwfile(buf, len, &l), PWF_SIG, "bad signature");

	/* A signature that matches the first 9 bytes but not the NUL. */
	build(64, 16, 13, 3, 32);
	buf[9] = '!';
	CHECK_EQ_INT(parse_pwfile(buf, len, &l), PWF_SIG,
		     "signature without its terminator");
}

/*
 * Walk each metadata field across its limit, from both sides. This is
 * what catches an off-by-one in the bounds chain: the shipped fixture
 * only sits on the boundary at the last field.
 */
static void test_parse_boundaries(void)
{
	static const char *names[] = { "hashsize", "ivsize", "datasize",
				       "padsize", "macsize" };
	static const enum pwfile_err errs[] = { PWF_HASHSIZE, PWF_IVSIZE,
						PWF_DATASIZE, PWF_PADSIZE,
						PWF_MACSIZE };
	struct pwfile_layout l;
	int i;

	for (i = 0; i < 5; i++) {
		size_t f[5] = { 0, 0, 0, 0, 0 };
		size_t len;
		int j;

		/* Make the earlier fields consume something real. */
		for (j = 0; j < i; j++) {
			f[j] = 8;
		}
		f[i] = 24;
		len = build(f[0], f[1], f[2], f[3], f[4]);

		CHECK_EQ_INT(parse_pwfile(buf, len, &l), PWF_OK,
			     "%s exactly reaching the end of the file must be "
			     "accepted",
			     names[i]);
		CHECK_EQ_INT(parse_pwfile(buf, len - 1, &l), errs[i],
			     "%s one byte past the end must be rejected",
			     names[i]);

		/*
		 * A field large enough to wrap the remaining counter.
		 * Keep the file size that the earlier fields were sized
		 * for, so the walk actually reaches field i.
		 */
		f[i] = SIZE_MAX;
		build(f[0], f[1], f[2], f[3], f[4]);
		CHECK_EQ_INT(parse_pwfile(buf, len, &l), errs[i],
			     "%s = SIZE_MAX must be rejected", names[i]);
	}
}

static void check_merge(const char *old, const char *forwho, const char *towhat,
			const char *want)
{
	unsigned char *np = NULL;
	size_t nplen = 0;
	size_t oldlen = old ? strlen(old) : 0;

	CHECK_EQ_INT(merge_user_entry(old, oldlen, forwho, towhat, &np, &nplen),
		     PWF_OK, "merge(%s) allocation", old ? old : "(no file)");
	if (np == NULL) {
		return;
	}
	CHECK(strcmp((char *)np, want) == 0,
	      "merge(old=%s, %s:%s)\n       got  [%s]\n       want [%s]",
	      old ? old : "(none)", forwho, towhat, (char *)np, want);
	CHECK_EQ_INT(nplen, strlen(want), "returned length matches contents");
	free(np);
}

static void test_merge(void)
{
	/* No existing file, and an existing but empty one. */
	check_merge(NULL, "root", "FakePassword4Testing",
		    "root:FakePassword4Testing\n");
	check_merge("", "root", "FakePassword4Testing",
		    "root:FakePassword4Testing\n");

	/* Replace in place, keeping position and the other entries. */
	check_merge("root:old\n", "root", "new", "root:new\n");
	check_merge("a:1\nroot:old\nb:2\n", "root", "new",
		    "a:1\nroot:new\nb:2\n");

	/* Append when the user is absent. */
	check_merge("a:1\nb:2\n", "root", "new", "a:1\nb:2\nroot:new\n");

	/*
	 * A user name that is a prefix of another must not match it, and
	 * must not be matched by it. Without the ':' guard, setting
	 * root's password would rewrite root2's line as well.
	 */
	check_merge("root2:keepme\n", "root", "new",
		    "root2:keepme\nroot:new\n");
	check_merge("root:a\nroot2:keepme\n", "root", "new",
		    "root:new\nroot2:keepme\n");
	check_merge("root2:b\n", "root2", "new", "root2:new\n");
	check_merge("rootling:x\nroot:a\n", "root", "new",
		    "rootling:x\nroot:new\n");

	/* A line that is exactly the user name, with no colon, is data. */
	check_merge("root\n", "root", "new", "root\nroot:new\n");

	/* Growth: a far longer password than the one replaced. */
	check_merge("a:1\nroot:x\nb:2\n", "root", "AAAAAAAAAAAAAAAAAAAA",
		    "a:1\nroot:AAAAAAAAAAAAAAAAAAAA\nb:2\n");

	/* Shrink. */
	check_merge("root:AAAAAAAAAAAAAAAAAAAA\n", "root", "x", "root:x\n");

	/*
	 * Duplicate entries for one user. Sizing from the real line count
	 * means every one is replaced and nothing overflows.
	 */
	check_merge("root:a\nroot:b\nroot:c\n", "root", "LONGERPASSWORD",
		    "root:LONGERPASSWORD\nroot:LONGERPASSWORD\n"
		    "root:LONGERPASSWORD\n");

	/* Missing trailing newline on the last line. */
	check_merge("a:1\nb:2", "c", "3", "a:1\nb:2\nc:3\n");
	check_merge("root:old", "root", "new", "root:new\n");

	/* Empty lines are dropped, as the previous strtok() did. */
	check_merge("a:1\n\n\nb:2\n", "c", "3", "a:1\nb:2\nc:3\n");
	check_merge("\n\n", "root", "new", "root:new\n");

	/* Maximum sized credentials, per MAX_SPEC_GRP_{USER,PASS}_LENGTH. */
	check_merge("sixteencharuser0:oldpassword\n", "sixteencharuser0",
		    "twentycharpassword12",
		    "sixteencharuser0:twentycharpassword12\n");
}

static void test_merge_truncates_at_nul(void)
{
	/*
	 * The decrypted buffer is sized by datasize and zero filled, so
	 * anything after an embedded NUL is padding, not content.
	 */
	const char old[] = "a:1\n\0b:2\n";
	unsigned char *np = NULL;
	size_t nplen = 0;

	CHECK_EQ_INT(merge_user_entry(old, sizeof(old) - 1, "c", "3", &np,
				      &nplen),
		     PWF_OK, "merge with an embedded NUL");
	if (np != NULL) {
		CHECK(strcmp((char *)np, "a:1\nc:3\n") == 0,
		      "content after a NUL is ignored, got [%s]", (char *)np);
		free(np);
	}
}

int main(void)
{
	test_parse_valid();
	test_parse_rejects();
	test_parse_boundaries();
	test_merge();
	test_merge_truncates_at_nul();
	return test_report("pwfile");
}
