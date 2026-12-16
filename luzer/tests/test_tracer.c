/*
 * SPDX-License-Identifier: ISC
 *
 * Copyright 2022-2025, Sergey Bronnikov
 */

/*
 * A regression test for the loop bound in lhash().
 *
 * lhash() is static, so its translation unit is included here to
 * reach it. Unlike luzer_impl, this test is built with UBSan: the
 * bound an inclusive end computes for an empty chunk name is a
 * pointer before the first byte of the key, and nothing but a
 * sanitizer can observe it, because the wrapped pointer compares
 * the loop out again on the way back.
 */
#include "tracer.c"

#include <stdio.h>
#include <stdlib.h>

/*
 * Chunk names the debug hook sees: a file, a C function, a chunk
 * loaded from a string, and the empty name load("") gives it.
 */
static const char *const sources[] = {
	"@test.lua",
	"=[C]",
	"=(load)",
	"x = 1",
	"",
};

/* Line numbers that fold one, two and three bytes into the hash. */
static const size_t lines[] = { 1, 0x100, 0x10001 };

NO_SANITIZE int
main(void)
{
	size_t i, j;

	for (i = 0; i < sizeof(sources) / sizeof(sources[0]); i++) {
		for (j = 0; j < sizeof(lines) / sizeof(lines[0]); j++)
			(void)lhash(sources[i], lines[j]);
	}

	printf("lhash: every chunk name hashed\n");

	return EXIT_SUCCESS;
}
