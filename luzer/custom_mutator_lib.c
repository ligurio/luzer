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
 * libFuzzer owns `data`: the buffer holds the current input, has
 * room for `max_size` bytes and is reused for every execution.
 * The mutator writes the new input into that buffer and returns
 * its length. So the buffer is neither freed nor replaced here,
 * and no pointer into Lua memory escapes: the string holding the
 * result is unreachable as soon as the Lua stack is restored.
 *
 * The Lua function is called through `lua_pcall()`, because there
 * is no protected frame between this callback and libFuzzer and
 * an error raised by the mutator would longjmp across its frames.
 * On a failure the buffer is left as it is and its length is
 * returned, which libFuzzer reads as an unmutated input.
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
	if (lua_pcall(L, 4, 1, 0) != 0) {
		lua_settop(L, top);
		return size;
	}

	size_t sz = 0;
	const char *buf = lua_tolstring(L, -1, &sz);
	if (!buf || sz > max_size) {
		lua_settop(L, top);
		return size;
	}
	memcpy(data, buf, sz);
	lua_settop(L, top);

	return sz;
}
