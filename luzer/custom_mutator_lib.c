/*
 * SPDX-License-Identifier: ISC
 *
 * Copyright 2022-2025, Sergey Bronnikov
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "lua.h"
#include "lauxlib.h"

#include "luzer.h"

/*
 * Report a failure of the custom mutator on stderr, once.
 *
 * `LLVMFuzzerCustomMutator()` has no channel to report an error:
 * it returns a size and nothing else, and libFuzzer cannot handle
 * an error raised by the mutator. Terminating the process is the
 * only way to hand the error over, and that turns a bug in the
 * fuzzing harness into a fuzzer crash, which is especially
 * undesirable in OSS-Fuzz. So the input is left unmutated and the
 * failure is printed instead. The mutator runs on every
 * execution, so a broken one would flood the log: only the first
 * failure is reported.
 */
static void
report_failure(const char *reason)
{
	static int reported = 0;

	if (reported != 0)
		return;
	reported = 1;
	fprintf(stderr, "ERROR: luzer: custom mutator failed: %s\n"
			"ERROR: luzer: the input is left unmutated, further "
			"failures are not reported.\n", reason);
}

/*
 * libFuzzer owns `data`: the buffer holds the current input, has
 * room for `max_size` bytes and is reused for every execution.
 * The mutator writes the new input into that buffer and returns
 * its length. So the buffer is neither freed nor replaced here,
 * and no pointer into Lua memory escapes: the string holding the
 * result is unreachable as soon as the Lua stack is restored.
 */
size_t
LLVMFuzzerCustomMutator(uint8_t* data, size_t size,
						size_t max_size, unsigned int seed)
{
	lua_State *L = get_global_lua_state();
	int top = lua_gettop(L);

	lua_pushcfunction(L, luaL_mutate);
	lua_pushlstring(L, (const char *)data, size);
	lua_pushinteger(L, (lua_Integer)size);
	lua_pushinteger(L, (lua_Integer)max_size);
	lua_pushinteger(L, (lua_Integer)seed);
	/*
	 * The Lua function is reached through `lua_pcall()`, because
	 * there is no protected frame between this callback and
	 * libFuzzer and an error raised by the mutator would longjmp
	 * across its frames. On a failure the buffer is left as it is
	 * and its own length is returned, which libFuzzer reads as an
	 * unmutated input.
	 */
	if (lua_pcall(L, 4, 1, 0) != 0) {
		const char *err = lua_tostring(L, -1);
		report_failure(err != NULL ? err : "unknown error");
		lua_settop(L, top);
		return size;
	}

	size_t sz = 0;
	const char *buf = lua_tolstring(L, -1, &sz);
	if (buf == NULL) {
		report_failure("the result is not a string");
		lua_settop(L, top);
		return size;
	}
	if (sz > max_size) {
		report_failure("the result is larger than max_size");
		lua_settop(L, top);
		return size;
	}
	memcpy(data, buf, sz);
	lua_settop(L, top);

	return sz;
}
