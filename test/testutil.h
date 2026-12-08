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

#ifndef PAM_IPMI_TESTUTIL_H
#define PAM_IPMI_TESTUTIL_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* meson interprets exit code 77 as "skipped". */
#define TEST_SKIP_EXIT 77

static int test_failures;
static int test_count;

#define CHECK(cond, ...)                                                       \
	do {                                                                   \
		test_count++;                                                  \
		if (!(cond)) {                                                 \
			test_failures++;                                       \
			fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);   \
			fprintf(stderr, __VA_ARGS__);                          \
			fprintf(stderr, "\n");                                 \
		}                                                              \
	} while (0)

#define CHECK_EQ_INT(got, want, ...)                                           \
	do {                                                                   \
		long long g_ = (long long)(got);                               \
		long long w_ = (long long)(want);                              \
		test_count++;                                                  \
		if (g_ != w_) {                                                \
			test_failures++;                                       \
			fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);   \
			fprintf(stderr, __VA_ARGS__);                          \
			fprintf(stderr, " (got %lld, want %lld)\n", g_, w_);   \
		}                                                              \
	} while (0)

static inline int test_report(const char *name)
{
	if (test_failures) {
		fprintf(stderr, "%s: %d/%d checks FAILED\n", name,
			test_failures, test_count);
		return 1;
	}
	fprintf(stderr, "%s: %d checks passed\n", name, test_count);
	return 0;
}

#endif /* PAM_IPMI_TESTUTIL_H */
