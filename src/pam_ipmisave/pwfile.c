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

/*
 * Parsing and editing of the /etc/ipmi_pass contents. Everything here is
 * a pure function of its arguments: no files, no crypto, no globals, so
 * it can be unit tested directly.
 */

#include "pwfile.h"

#include <stdlib.h>
#include <string.h>

enum pwfile_err parse_pwfile(const unsigned char *buf, size_t len,
			     struct pwfile_layout *out)
{
	const metapassstruct *mp;
	size_t remaining;

	if (buf == NULL || out == NULL || len < sizeof(*mp)) {
		return PWF_SHORT;
	}
	if (len > PWFILE_MAX_SIZE) {
		return PWF_TOOBIG;
	}

	mp = (const metapassstruct *)buf;
	if (memcmp(mp->signature, META_PASSWD_SIG, sizeof(META_PASSWD_SIG)) !=
	    0) {
		return PWF_SIG;
	}

	/*
	 * Walk the remaining byte count down through the regions in the
	 * order they appear. Each field is rejected if it would reach
	 * past what is left, so no subtraction can wrap.
	 */
	remaining = len - sizeof(*mp);
	if (mp->hashsize > remaining) {
		return PWF_HASHSIZE;
	}
	remaining -= mp->hashsize;
	if (mp->ivsize > remaining) {
		return PWF_IVSIZE;
	}
	remaining -= mp->ivsize;
	if (mp->datasize > remaining) {
		return PWF_DATASIZE;
	}
	remaining -= mp->datasize;
	if (mp->padsize > remaining) {
		return PWF_PADSIZE;
	}
	remaining -= mp->padsize;
	if (mp->macsize > remaining) {
		return PWF_MACSIZE;
	}

	out->hash = buf + sizeof(*mp);
	out->hashsize = mp->hashsize;
	out->iv = out->hash + mp->hashsize;
	out->ivsize = mp->ivsize;
	out->data = out->iv + mp->ivsize;
	out->datasize = mp->datasize;
	out->padsize = mp->padsize;
	out->mac = out->data + mp->datasize + mp->padsize;
	out->macsize = mp->macsize;

	return PWF_OK;
}

const char *pwfile_err_str(enum pwfile_err err)
{
	switch (err) {
	case PWF_OK:
		return "no error";
	case PWF_SHORT:
		return "password file is shorter than its metadata header";
	case PWF_TOOBIG:
		return "password file is implausibly large";
	case PWF_SIG:
		return "password file signature does not match";
	case PWF_HASHSIZE:
		return "hashsize runs past the end of the password file";
	case PWF_IVSIZE:
		return "ivsize runs past the end of the password file";
	case PWF_DATASIZE:
		return "datasize runs past the end of the password file";
	case PWF_PADSIZE:
		return "padsize runs past the end of the password file";
	case PWF_MACSIZE:
		return "macsize runs past the end of the password file";
	case PWF_NOMEM:
		return "out of memory";
	}
	return "unknown error";
}

/*
 * Line iteration over a fixed length buffer. Unlike strtok() this does
 * not modify the buffer, which lets merge_user_entry() measure the
 * output before allocating it. Empty lines are skipped, matching the
 * strtok() behaviour this replaced.
 */
struct line_iter {
	const char *p;
	const char *end;
};

static void line_iter_init(struct line_iter *it, const char *buf, size_t len)
{
	it->p = buf;
	/* Stop at an embedded NUL, as strtok() would have. */
	it->end = buf ? buf + strnlen(buf, len) : NULL;
}

static int line_iter_next(struct line_iter *it, const char **line,
			  size_t *linelen)
{
	const char *nl;

	while (it->p < it->end && *it->p == '\n') {
		it->p++;
	}
	if (it->p >= it->end) {
		return 0;
	}
	nl = memchr(it->p, '\n', (size_t)(it->end - it->p));
	*line = it->p;
	*linelen = nl ? (size_t)(nl - it->p) : (size_t)(it->end - it->p);
	it->p = nl ? nl + 1 : it->end;
	return 1;
}

/* Does this line hold an entry for forwho? */
static int line_is_user(const char *line, size_t linelen, const char *forwho,
			size_t forwholen)
{
	return linelen > forwholen && line[forwholen] == ':' &&
	       memcmp(line, forwho, forwholen) == 0;
}

enum pwfile_err merge_user_entry(const char *old, size_t oldlen,
				 const char *forwho, const char *towhat,
				 unsigned char **np, size_t *nplen)
{
	size_t forwholen = strlen(forwho);
	size_t towhatlen = strlen(towhat);
	/* "<forwho>:<towhat>\n" */
	size_t entrylen = forwholen + towhatlen + 2;
	struct line_iter it;
	const char *line;
	size_t linelen;
	size_t needed = 0;
	size_t written = 0;
	int found = 0;
	char *out;

	if (np == NULL || nplen == NULL) {
		return PWF_NOMEM;
	}
	*np = NULL;
	*nplen = 0;

	/*
	 * First pass: measure. Every line is copied verbatim except the
	 * ones belonging to forwho, which are replaced. Sizing from the
	 * real line count means the second pass cannot overflow, so
	 * there is no truncation case to handle.
	 */
	line_iter_init(&it, old, oldlen);
	while (line_iter_next(&it, &line, &linelen)) {
		if (line_is_user(line, linelen, forwho, forwholen)) {
			found = 1;
			needed += entrylen;
		} else {
			needed += linelen + 1;
		}
	}
	if (!found) {
		needed += entrylen;
	}

	out = malloc(needed + 1);
	if (out == NULL) {
		return PWF_NOMEM;
	}

	/* Second pass: build. */
	line_iter_init(&it, old, oldlen);
	while (line_iter_next(&it, &line, &linelen)) {
		if (line_is_user(line, linelen, forwho, forwholen)) {
			memcpy(out + written, forwho, forwholen);
			written += forwholen;
			out[written++] = ':';
			memcpy(out + written, towhat, towhatlen);
			written += towhatlen;
		} else {
			memcpy(out + written, line, linelen);
			written += linelen;
		}
		out[written++] = '\n';
	}
	if (!found) {
		memcpy(out + written, forwho, forwholen);
		written += forwholen;
		out[written++] = ':';
		memcpy(out + written, towhat, towhatlen);
		written += towhatlen;
		out[written++] = '\n';
	}
	out[written] = '\0';

	*np = (unsigned char *)out;
	*nplen = written;
	return PWF_OK;
}
