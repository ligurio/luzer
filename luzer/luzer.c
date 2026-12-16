/*
 * SPDX-License-Identifier: ISC
 *
 * Copyright 2022-2025, Sergey Bronnikov
 */

#define _GNU_SOURCE
#include "lua.h"
#include "lualib.h"
#include "lauxlib.h"
#ifdef LUA_HAS_JIT
#include "luajit.h"
#endif /* LUA_HAS_JIT */
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <signal.h>
#include <string.h>
#include <dlfcn.h>
#include <libgen.h>
#include <fcntl.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/limits.h>
#else
#include <limits.h>
#endif

#include "fuzzed_data_provider.h"
#include "counters.h"
#include "compat.h"
#include "macros.h"
#include "metrics.h"
#include "tracer.h"
#include "config.h"
#include "luzer.h"

#define TEST_ONE_INPUT_FUNC "luzer_test_one_input"
#define CUSTOM_MUTATOR_FUNC "luzer_custom_mutator"
#ifdef __APPLE__
#define CUSTOM_MUTATOR_LIB "libcustom_mutator.dylib"
#else
#define CUSTOM_MUTATOR_LIB "libcustom_mutator.so"
#endif /* __APPLE__ */
#define DEBUG_HOOK_FUNC "luzer_custom_hook"
#define MP_MODE_ENV "LUZER_MULTIPROCESS_MODE"

static lua_State *LL;
#if defined(LUA_HAS_JIT) && defined(LUAJIT_FRIENDLY_MODE)
static int jit_status = 0;
#endif /* LUA_HAS_JIT && LUAJIT_FRIENDLY_MODE */

int internal_hook_disabled = 0;
/*
 * True when the process was spawned by libFuzzer's -fork/-jobs via
 * exec(), i.e. by a luzer parent process. Such children must not
 * print metrics: the parent prints the report once.
 */
static bool is_child = false;

#define LUA_SETHOOK(lua_state, hook, mask, count) \
	do { \
		if (!internal_hook_disabled) \
			lua_sethook((lua_state), (hook), (mask), (count)); \
	} while(0)

NO_SANITIZE static void
set_global_lua_state(lua_State *L)
{
	LL = L;
}

NO_SANITIZE lua_State *
get_global_lua_state(void)
{
	if (!LL) {
		fprintf(stderr, "Lua state is not initialized.\n");
		abort();
	}

	return LL;
}

#ifdef __cplusplus
extern "C" {
#endif
typedef int (*UserCb)(const uint8_t* Data, size_t Size);
int LLVMFuzzerRunDriver(int* argc, char*** argv,
                        int (*UserCb)(const uint8_t* Data, size_t Size));
void __sanitizer_cov_8bit_counters_init(uint8_t* start, uint8_t* stop);

// [pcs_beg, pcs_end) is an array of ptr-sized integers representing
// pairs [PC, PCFlags] for every instrumented block in the current DSO.
// Capture this array in order to read the PCs and their Flags.
// The number of PCs and PCFlags for a given DSO is the same as the number
// of 8-bit counters (-fsanitize-coverage=inline-8bit-counters), or
// boolean flags (-fsanitize-coverage=inline=bool-flags), or trace_pc_guard
// callbacks (-fsanitize-coverage=trace-pc-guard).
// A PCFlags describes the basic block:
//  * bit0: 1 if the block is the function entry block, 0 otherwise.
void __sanitizer_cov_pcs_init(uint8_t* pcs_beg, uint8_t* pcs_end);

/**
 * Sets the callback to be called right before death on error.
 * Passing 0 will unset the callback. Called in libfuzzer_driver.cpp.
 */
NO_SANITIZE void
__sanitizer_set_death_callback(void (*callback)(void))
{
	/* cleanup(); */
}

/**
 * Suppress libFuzzer warnings about missing sanitizer methods in non-sanitizer
 * builds.
 */
NO_SANITIZE int
__sanitizer_acquire_crash_state(void)
{
	return 1;
}

/**
 * Print a Lua stack trace leading to this call.
 * Useful for debugging user code.
 * See http://www.lua.org/manual/5.2/manual.html#luaL_traceback
 */
NO_SANITIZE void
__sanitizer_print_stack_trace(void)
{
	lua_State *L = get_global_lua_state();
	lua_State *L1 = luaL_newstate();
	luaL_traceback(L, L1, "traceback", 3);
	lua_close(L1);
}
#ifdef __cplusplus
} /* extern "C" */
#endif

NO_SANITIZE char *
get_symbol_path(void *addr) {
	Dl_info dl_info;
	if (dladdr(addr, &dl_info)) {
		if (!dl_info.dli_sname)
			return NULL;
	} else {
		/*
		 * The specified address in `addr` could not be matched to
		 * a shared object.
		 */
		return NULL;
	}
	char *path = realpath(dl_info.dli_fname, NULL);
	if (!path) {
		perror("realpath");
		return NULL;
	}
	return path;
}

const char *dso_path_lf_asan;
const char *dso_path_lf_ubsan;
const char *dso_path_libcustom_mutator;

NO_SANITIZE void
init(void)
{
	if (!&LLVMFuzzerRunDriver) {
		printf("LLVMFuzzerRunDriver symbol not found. This means "
        "you had an old version of Clang installed when you built luzer.\n");
        /* TODO: exit */
        assert(NULL);
	}

	char *coverage_symbols_location =
		get_symbol_path((void*)&__sanitizer_cov_8bit_counters_init);
	char *libFuzzer_symbols_location =
		get_symbol_path((void*)&LLVMFuzzerRunDriver);
	if (libFuzzer_symbols_location && coverage_symbols_location &&
	    strcmp(libFuzzer_symbols_location, coverage_symbols_location) != 0) {
        fprintf(stderr,
        "WARNING: Coverage symbols are being provided by a library other than "
        "libFuzzer. This will result in a broken Lua code coverage and "
        "severely impacted native extension code coverage. Symbols are coming "
        "from this library: %s\n", coverage_symbols_location);
	}
	free(coverage_symbols_location);
	free(libFuzzer_symbols_location);

	char path[PATH_MAX];
	char *base_path = get_symbol_path((void *)&get_symbol_path);
	if (!base_path) {
		return;
	}
	const char *base_dir = dirname(base_path);

	snprintf(path, PATH_MAX, "%s/%s", base_dir, CUSTOM_MUTATOR_LIB);
	dso_path_libcustom_mutator = strdup(path);
	if (access(dso_path_libcustom_mutator, F_OK))
		perror("access");

	snprintf(path, PATH_MAX, "%s/%s", base_dir, dso_asan_string());
	dso_path_lf_asan = strdup(path);
	if (access(dso_path_lf_asan, F_OK))
		perror("access");

	snprintf(path, PATH_MAX, "%s/%s", base_dir, dso_ubsan_string());
	dso_path_lf_ubsan = strdup(path);
	if (access(dso_path_lf_ubsan, F_OK))
		perror("access");

	free(base_path);
}

NO_SANITIZE static void
sig_handler(int sig)
{
	switch (sig) {
	case SIGSEGV:
		__sanitizer_print_stack_trace();
		_exit(139);
	}
}

/* Returns the current status of the JIT compiler. */
#if defined(LUA_HAS_JIT) && defined(LUAJIT_FRIENDLY_MODE)
NO_SANITIZE static int
luajit_has_enabled_jit(lua_State *L)
{
	lua_getglobal(L, "jit");
	lua_getfield(L, -1, "status");
	/*
	 * `jit.status()` returns the current status of the JIT
	 * compiler. The first result is either true or false if the
	 * JIT compiler is turned on or off. The remaining results are
	 * strings for CPU-specific features and enabled optimizations.
	 * The remaining results are not interested, we discard them.
	 */
	lua_pcall(L, 0, 1, 0);
	return lua_toboolean(L, -1);
}
#endif /* LUA_HAS_JIT && LUAJIT_FRIENDLY_MODE */

NO_SANITIZE int
luaL_mutate(lua_State *L)
{
	int index = lua_gettop(L);
	if (index != 4) {
		luaL_error(L, "required arguments: data, size, max_size, seed");
	}
	lua_getglobal(L, CUSTOM_MUTATOR_FUNC);
	if (lua_isfunction(L, -1) != 1) {
		luaL_error(L, "no luzer_custom_mutator is defined");
	}
	lua_insert(L, 5);
	lua_call(L, 6, 1);

	if (lua_isstring(L, -1) != 1) {
		luaL_error(L, "_mutate() must return a string");
	}

	return 1;
}

NO_SANITIZE static int
luaL_set_custom_mutator(lua_State *L)
{
	if (lua_isfunction(L, -1) != 1)
		luaL_error(L, "custom_mutator is not a Lua function.");
	lua_setglobal(L, CUSTOM_MUTATOR_FUNC);

	return 0;
}

NO_SANITIZE static int
luaL_test_one_input(lua_State *L)
{
	lua_getglobal(L, TEST_ONE_INPUT_FUNC);
	if (lua_isfunction(L, -1) != 1) {
		lua_settop(L, 0);
		luaL_error(L, "no luzer_test_one_input is defined");
	}
	lua_insert(L, -2);
	lua_call(L, 1, 1);

	int rc = 0;
	if (lua_isnumber(L, 1) == 1)
		rc = lua_tonumber(L, 1);
	lua_settop(L, 0);

	return rc;
}

__attribute__((destructor)) static void
teardown(void)
{
	/*
	 * Child processes spawned by libFuzzer's -fork/-jobs via exec()
	 * skip printing; the spawning process prints the metrics once here.
	 * The destructor runs for -fork (libFuzzer calls exit()) and for
	 * -jobs (LLVMFuzzerRunDriver() returns normally).
	 */
	if (!is_child)
		metrics_print();
}

NO_SANITIZE int
TestOneInput(const uint8_t* data, size_t size) {
	lua_State *L = get_global_lua_state();

	char *buf = malloc(size + 1 * sizeof(*buf));
	if (!buf) {
		perror("malloc");
		exit(EXIT_FAILURE);
	}
	memcpy(buf, data, size);
	buf[size] = '\0';

#if defined(LUA_HAS_JIT) && defined(LUAJIT_FRIENDLY_MODE)
	metrics_enable_luajit_hooks(L);
	if (jit_status) {
		if (!luaJIT_setmode(L, 0, LUAJIT_MODE_ON))
			luaL_error(L, "cannot turn a JIT compiler on");
		lua_pushlstring(L, buf, size);
		/* Returned value is not handled. */
		luaL_test_one_input(L);
		if (!luaJIT_setmode(L, 0, LUAJIT_MODE_OFF))
			luaL_error(L, "cannot turn a JIT compiler off");
	}
	metrics_disable_luajit_hooks(L);
#endif /* LUA_HAS_JIT && LUAJIT_FRIENDLY_MODE */

	/**
	 * Enable debug hook.
	 *
	 * Hook is called when the Lua interpreter calls a function
	 * and when the interpreter is about to start the execution
	 * of a new line of code, or when it jumps back in the code
	 * (even to the same line).
	 * https://www.lua.org/pil/23.2.html
	 */
	LUA_SETHOOK(L, debug_hook, LUA_MASKCALL | LUA_MASKLINE, 0);

	lua_pushlstring(L, buf, size);
	int rc = luaL_test_one_input(L);
	free(buf);

	/* Disable debug hook. */
	LUA_SETHOOK(L, debug_hook, 0, 0);

	return rc;
}

NO_SANITIZE static int
luaL_cleanup(lua_State *L)
{
	lua_pushnil(L);
	lua_setglobal(L, TEST_ONE_INPUT_FUNC);
	lua_pushnil(L);
	lua_setglobal(L, DEBUG_HOOK_FUNC);
	lua_pushnil(L);
	lua_setglobal(L, CUSTOM_MUTATOR_FUNC);
	return 0;
}

NO_SANITIZE static int
luaL_path(lua_State *L) {
	lua_createtable(L, 0, 3);

	lua_pushstring(L, "asan");
	lua_pushstring(L, dso_path_lf_asan);
	lua_settable(L, -3);

	lua_pushstring(L, "ubsan");
	lua_pushstring(L, dso_path_lf_ubsan);
	lua_settable(L, -3);

	return 1;
}

/**
 * We couldn't define custom mutator function in a compile-time,
 * so we define it in runtime - when user has specified a Lua
 * function with custom mutator. LibFuzzer uses custom mutator
 * defined by user when a function LLVMFuzzerCustomMutator has been defined.
 * We define that function in a shared library and preload it when
 * user defines a Lua function with custom mutator.
 * LLVMFuzzerCustomMutator executes a Lua function, mutates portion of data
 * and returns it back to LibFuzzer. Shared library is located
 * at the same directory where the main shared library with luzer's
 * implementation is placed. To search it's location we search
 * shared library CUSTOM_MUTATOR_LIB in directories listed in
 * environment variable LUA_CPATH.
 */
NO_SANITIZE static int
load_custom_mutator_lib(const char *so_path) {
	int rc;
	void *custom_mutator_lib = dlopen(so_path, RTLD_LAZY);
	if (!custom_mutator_lib) {
		DEBUG_PRINT("dlopen");
		return -1;
	}
	const void *custom_mutator = dlsym(custom_mutator_lib, "LLVMFuzzerCustomMutator");
	if (!custom_mutator) {
		DEBUG_PRINT("dlsym");
		return -1;
	}
	rc = dlclose(custom_mutator_lib);
	if (rc) {
		DEBUG_PRINT("dlclose");
		return -1;
	}
	return 0;
}

/* Find amount of fields in the table at the given stack index. */
NO_SANITIZE int
table_nkeys(lua_State *L, int idx)
{
	int len = 0;
	/*
	 * Resolve a relative index before pushing the iteration key, so
	 * callers can pass an index as usually done in the Lua C API.
	 */
	if (idx < 0)
		/* +1: Lua indices are 1-based, -1 is the top. */
		idx = lua_gettop(L) + idx + 1;
	/* Push starting `nil` for iterations. */
	lua_pushnil(L);
	while (lua_next(L, idx) != 0) {
		/*
		 * Remove `value` from the stack. Keeps `key` for
		 * the next iteration.
		 */
		lua_pop(L, 1);
		len++;
	}
	return len;
}

NO_SANITIZE static void
free_argv(int argc, char **argv)
{
	/* Free allocated argv strings and the buffer. */
	for (int i = 0; i < argc; i++)
		free(argv[i]);
	free(argv);
}

NO_SANITIZE static int
luaL_fuzz(lua_State *L)
{
	bool multiprocess = false;
	if (lua_gettop(L) != 5) {
		luaL_error(L, "Fuzz expects 5 arguments");
	}
	const char *str = luaL_checkstring(L, -2);
	char *argv_0 = strdup(str);
	if (lua_istable(L, -3) == 0) {
		luaL_error(L, "opts is not a table");
	}
	if (lua_istable(L, -1) == 0) {
		luaL_error(L, "corpus dirs are not a table");
	}
	int n_corpus = (int)lua_rawlen(L, -1);
	/*
	 * Validate corpus entries before allocating `argv`, so that a
	 * bad element cannot longjmp past its cleanup.
	 */
	for (int i = 1; i <= n_corpus; i++) {
		lua_rawgeti(L, -1, i);
		(void)luaL_checkstring(L, -1);
		lua_pop(L, 1);
	}
	/*
	 * Validate the options for the same reason, and because the
	 * loop below reads the flag name straight out of the key slot
	 * that `lua_next()` uses as its cursor. `lua_tostring()`
	 * rewrites a number there in place, which confuses
	 * `lua_next()`: the traversal then either aborts or resumes
	 * at the position of the rewritten key and visits fewer
	 * entries than `table_nkeys()` counted, which leaves `argv`
	 * slots below `argc` unwritten for `LLVMFuzzerRunDriver()`
	 * and `free_argv()`. A value that is neither a string nor a
	 * number converts to NULL. The index is absolute because
	 * the traversal moves the top.
	 */
	const int opts_idx = lua_gettop(L) - 2;
	lua_pushnil(L);
	while (lua_next(L, opts_idx) != 0) {
		if (lua_type(L, -2) != LUA_TSTRING)
			luaL_error(L, "option name is not a string");
		if (lua_type(L, -1) != LUA_TSTRING &&
		    lua_type(L, -1) != LUA_TNUMBER)
			luaL_error(L, "option \"%s\" is not a string or "
				      "a number", lua_tostring(L, -2));
		lua_pop(L, 1);
	}
	/* 0 element -- test name. Last -- ending NULL. */
	int n_opts = table_nkeys(L, -3);
	int argc = n_opts + n_corpus + 1;
	char **argv = malloc((argc + 1) * sizeof(*argv));
	if (!argv)
		luaL_error(L, "not enough memory");

	argv[0] = argv_0;

	/*
	 * Corpus directories go after the flags and in the same order as
	 * they were passed on the command line. LibFuzzer treats the first
	 * directory as the output one in merge mode.
	 */
	for (int i = 1; i <= n_corpus; i++) {
		lua_rawgeti(L, -1, i);
		/* The entries were checked above. */
		argv[n_opts + i] = strdup(lua_tostring(L, -1));
		lua_pop(L, 1);
	}
	lua_pop(L, 2); /* corpus dirs and test command */

	/* First key to start iteration. */
	lua_pushnil(L);
	int n_arg = 1;
	while (lua_next(L, -2) != 0) {
		/*
		 * The key is a string and the value converts, both
		 * checked above.
		 */
		const char *key = lua_tostring(L, -2);
		const char *value = lua_tostring(L, -1);
		if ((strcmp(key, "fork") == 0 || strcmp(key, "jobs") == 0) &&
		    atoi(value) > 0)
			multiprocess = true;
		/*
		 * Lua debug hook is used for code instrumentation, but it
		 * is also used by luacov. Only one hook can be enabled at
		 * the same time, so we disable our own hook for
		 * instrumentation to allow luacov work.
		 */
		if ((strcmp(key, "runs") == 0) &&
		    (atoi(value) == 1)) {
				internal_hook_disabled = 1;
				fprintf(stderr, "INFO: Lua debug hook is disabled.\n");
		}
		size_t arg_len = strlen(key) + strlen(value) + 3;
		char *arg = malloc(arg_len * sizeof(*arg));
		if (!arg)
			luaL_error(L, "not enough memory");
		snprintf(arg, arg_len, "-%s=%s", key, value);
		argv[n_arg++] = arg;
		lua_pop(L, 1);
	}

	argv[argc] = NULL;
	lua_pop(L, 1);

#ifdef DEBUG
	char **p = argv;
	while(*p++) {
		if (*p)
			DEBUG_PRINT("libFuzzer arg - '%s'\n", *p);
	}
#endif /* DEBUG */

	/* Processing a function with custom mutator. */
	if (!lua_isnil(L, -1) && (lua_isfunction(L, -1) == 1)) {
			if (load_custom_mutator_lib(dso_path_libcustom_mutator)) {
				free_argv(argc, argv);
				luaL_error(L, "function LLVMFuzzerCustomMutator is not available");
			}
			luaL_set_custom_mutator(L);
	} else {
		lua_pop(L, 1);
	}

	/* Processing a function LLVMFuzzerTestOneInput. */
	if (lua_isfunction(L, -1) != 1) {
		free_argv(argc, argv);
		luaL_error(L, "test_one_input is not a Lua function");
	}
	lua_setglobal(L, TEST_ONE_INPUT_FUNC);

	lua_pushboolean(L, 1);

	struct sigaction act;
	memset(&act, 0, sizeof(act));
	act.sa_handler = sig_handler;
	sigaction(SIGSEGV, &act, NULL);

	lua_getglobal(L, TEST_ONE_INPUT_FUNC);
	if (lua_isfunction(L, -1) != 1) {
		free_argv(argc, argv);
		luaL_error(L, "test_one_input is not defined");
	}
	lua_pop(L, -1);

#if defined(LUA_HAS_JIT) && defined(LUAJIT_FRIENDLY_MODE)
	jit_status = luajit_has_enabled_jit(L);
#endif
	/*
	 * Register the counters and PC table before the run loop.
	 * libFuzzer prints and validates the registered modules when
	 * it starts, so doing this here, rather than on the first
	 * input, puts the luzer table into that report and checks its
	 * counters against its PC entries. The allocation is handed
	 * over once and stays live for the whole run.
	 */
	const counter_and_pc_table_range alloc = allocate_counters_and_pcs();
	if (alloc.counters_start && alloc.counters_end) {
		__sanitizer_cov_8bit_counters_init(alloc.counters_start,
										   alloc.counters_end);
	}
	if (alloc.pctable_start && alloc.pctable_end) {
		__sanitizer_cov_pcs_init(alloc.pctable_start, alloc.pctable_end);
	}

	set_global_lua_state(L);

	/*
	 * Mark child processes spawned by libFuzzer's -fork/-jobs via
	 * exec() so that they skip metrics printing. The marker is
	 * inherited through the environment and checked at library
	 * initialization (is_child).
	 */
	if (multiprocess && !is_child)
		setenv(MP_MODE_ENV, "1", 1);

	int rc = LLVMFuzzerRunDriver(&argc, &argv, &TestOneInput);

	free_argv(argc, argv);
	luaL_cleanup(L);

	lua_pushnumber(L, rc);

	return 1;
}

static const struct luaL_Reg Module[] = {
	{ "Fuzz", luaL_fuzz },
	{ "FuzzedDataProvider", luaL_fuzzed_data_provider },
	{ "_set_custom_mutator", luaL_set_custom_mutator },
	{ "_mutate", luaL_mutate },
	{ NULL, NULL }
};

NO_SANITIZE int
luaopen_luzer_impl(lua_State *L)
{
	init();

#if LUA_VERSION_NUM == 501
	luaL_register(L, "luzer_impl", Module);
#else
	luaL_newlib(L, Module);
#endif
	lua_pushliteral(L, "_LUZER_VERSION");
	lua_pushstring(L, luzer_version_string());
	lua_rawset(L, -3);

	lua_pushliteral(L, "_LLVM_VERSION");
	lua_pushstring(L, llvm_version_string());
	lua_rawset(L, -3);

	lua_pushliteral(L, "_LUA_VERSION");
	lua_pushstring(L, LUA_RELEASE);
	lua_rawset(L, -3);

	lua_pushliteral(L, "path");
	luaL_path(L);
	lua_rawset(L, -3);

	fdp_metatable_init(L);

	is_child = getenv(MP_MODE_ENV) != NULL;

	if (!getenv("DISABLE_LUAJIT_METRICS"))
		metrics_use_luajit_hooks();

	return 1;
}
