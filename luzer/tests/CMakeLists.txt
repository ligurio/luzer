include(MakeLuaPath)

make_lua_path(LUA_CPATH
  PATHS
  ${PROJECT_BINARY_DIR}/luzer/?${CMAKE_SHARED_LIBRARY_SUFFIX}
  ${PROJECT_BINARY_DIR}/luzer/tests/?${CMAKE_SHARED_LIBRARY_SUFFIX}
)

make_lua_path(LUA_PATH
  PATHS
  ${PROJECT_SOURCE_DIR}/?/?.lua
  ${PROJECT_SOURCE_DIR}/?/init.lua
)

if(CMAKE_SYSTEM_NAME STREQUAL "Darwin")
  SetClangLibPath("libclang_rt.asan_osx_dynamic.dylib" ASAN_LIBRARY_PATH)
  # By default, `abort_on_error` is set to 0 on Linux (disabled),
  # but on macOS it is set to 1 (enabled) by default. When
  # `abort_on_error` is enabled, the AddressSanitizer calls
  # `abort()` instead of `_exit()` after printing the error report
  # and CTest considers such tests to be failed.
  string(JOIN ":" ASAN_OPTIONS
    abort_on_error=0
  )
endif()

add_test(
  NAME luzer_unit_test
  COMMAND ${LUA_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_unit.lua
  WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
)
set_tests_properties(luzer_unit_test PROPERTIES
  ENVIRONMENT "LUA_PATH=${LUA_PATH};LUA_CPATH=${LUA_CPATH};"
)

add_test(
  NAME luzer_e2e_test
  COMMAND ${LUA_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_e2e.lua
  WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
)
set_tests_properties(luzer_e2e_test PROPERTIES
  ENVIRONMENT "LUA_CPATH=${LUA_CPATH};LUA_PATH=${LUA_PATH}"
  PASS_REGULAR_EXPRESSION "test_e2e.lua:7: assert has triggered"
)

# Regression tests for LLVMFuzzerCustomMutator(). The mode is passed in
# the environment, because the command line is reserved for libFuzzer
# flags. PASS relies on CTest ignoring the exit code when
# PASS_REGULAR_EXPRESSION is set.

# libFuzzer reaches LLVMFuzzerCustomMutator() through a weak reference
# in the object that links it, and that reference is bound when luzer
# is loaded. The shim lives in a shared library of its own, which
# load_custom_mutator_lib() only probes with dlopen()/dlclose(), so the
# definition has to be in the global scope beforehand: preload it.
set(CUSTOM_MUTATOR_DSO
  ${PROJECT_BINARY_DIR}/luzer/libcustom_mutator${CMAKE_SHARED_LIBRARY_SUFFIX})
if(CMAKE_SYSTEM_NAME STREQUAL "Darwin")
  set(CUSTOM_MUTATOR_PRELOAD "DYLD_INSERT_LIBRARIES=${CUSTOM_MUTATOR_DSO}")
else()
  set(CUSTOM_MUTATOR_PRELOAD "LD_PRELOAD=${CUSTOM_MUTATOR_DSO}")
endif()

# The mutated bytes must be copied into the buffer owned by libFuzzer.
# Before the fix the shim freed that buffer and returned a pointer into
# a Lua string, so the target never saw the mutated input.
add_test(
  NAME luzer_custom_mutator_test
  COMMAND ${LUA_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_custom_mutator.lua
          -runs=1000
  WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
)
set_tests_properties(luzer_custom_mutator_test PROPERTIES
  ENVIRONMENT "LUZER_MUTATOR_MODE=ok;${CUSTOM_MUTATOR_PRELOAD};LUA_CPATH=${LUA_CPATH};LUA_PATH=${LUA_PATH}"
  PASS_REGULAR_EXPRESSION "the target received the mutated input"
  FAIL_REGULAR_EXPRESSION "custom mutator failed"
)

# An error raised by the Lua mutator must be reported once and must not
# stop the run: there is no protected frame between the callback and
# libFuzzer, and libFuzzer cannot handle an error from the mutator.
add_test(
  NAME luzer_custom_mutator_error_test
  COMMAND ${LUA_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_custom_mutator.lua
          -runs=1000
  WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
)
# A single regular expression is used because PASS_REGULAR_EXPRESSION
# treats a list of expressions as alternatives. `.` matches newlines,
# so the FAIL expression matches the message reported twice, i.e. once
# per execution rather than once per process.
set_tests_properties(luzer_custom_mutator_error_test PROPERTIES
  ENVIRONMENT "LUZER_MUTATOR_MODE=error;${CUSTOM_MUTATOR_PRELOAD};LUA_CPATH=${LUA_CPATH};LUA_PATH=${LUA_PATH}"
  PASS_REGULAR_EXPRESSION
    "custom mutator failed: .*broken mutator.*Done 1000 runs"
  FAIL_REGULAR_EXPRESSION
    "custom mutator failed.*custom mutator failed"
)

# A result larger than max_size must not be written to the buffer: the
# input is left unmutated and the failure is reported.
add_test(
  NAME luzer_custom_mutator_oversized_test
  COMMAND ${LUA_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_custom_mutator.lua
          -runs=1000
  WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
)
set_tests_properties(luzer_custom_mutator_oversized_test PROPERTIES
  ENVIRONMENT "LUZER_MUTATOR_MODE=oversized;${CUSTOM_MUTATOR_PRELOAD};LUA_CPATH=${LUA_CPATH};LUA_PATH=${LUA_PATH}"
  PASS_REGULAR_EXPRESSION
    "custom mutator failed: the result is larger than max_size.*Done 1000 runs"
  FAIL_REGULAR_EXPRESSION
    "custom mutator failed.*custom mutator failed"
)

add_test(
  NAME luzer_coverage_feedback_test
  COMMAND ${LUA_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_coverage.lua
  WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
)
# The test bounds itself by an execution budget and a wall-clock limit;
# the CTest timeout is a backstop. PASS relies on CTest ignoring the exit
# code when PASS_REGULAR_EXPRESSION is set: the guarded branch aborts on
# purpose.
set_tests_properties(luzer_coverage_feedback_test PROPERTIES
  ENVIRONMENT "LUA_CPATH=${LUA_CPATH};LUA_PATH=${LUA_PATH}"
  PASS_REGULAR_EXPRESSION "coverage feedback reached the guarded branch"
  # A counter/PC-table size mismatch aborts libFuzzer before the branch
  # could be reached; name that class of bug explicitly.
  FAIL_REGULAR_EXPRESSION "coverage PC tables does not match"
  TIMEOUT 600
)

add_test(
  NAME luzer_counters_registered_test
  COMMAND ${LUA_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_registration.lua
  WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
)
# The luzer counter table has 2^18 entries, so its module appears in the
# startup report as "262144 [0x..."; the native instrumentation of the
# shared library is far smaller. libFuzzer checks the PC table against
# the counters at startup and aborts on a mismatch.
set_tests_properties(luzer_counters_registered_test PROPERTIES
  ENVIRONMENT "LUA_CPATH=${LUA_CPATH};LUA_PATH=${LUA_PATH}"
  PASS_REGULAR_EXPRESSION "262144 \\[0x"
  FAIL_REGULAR_EXPRESSION "coverage PC tables does not match"
)

add_test(
  NAME luzer_options_corpus_path_via_table_test
  COMMAND ${LUA_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_options_1.lua
          -max_total_time=1
)
set_tests_properties(luzer_options_corpus_path_via_table_test PROPERTIES
  ENVIRONMENT "LUA_CPATH=${LUA_CPATH};LUA_PATH='${LUA_PATH}'"
  PASS_REGULAR_EXPRESSION
    "ERROR: The required directory \"undefined\" does not exist"
)

file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/seed_corpus)
add_test(
  NAME luzer_options_corpus_path_via_option_test
  COMMAND ${LUA_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_options_1.lua
          -runs=1 seed_corpus
  WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
)
# The script also sets `corpus = "undefined"` in the options table.
# Corpus directories passed on the command line must take precedence
# over that option, so the invalid fallback must not reach libFuzzer.
set_tests_properties(luzer_options_corpus_path_via_option_test PROPERTIES
  ENVIRONMENT "LUA_CPATH=${LUA_CPATH};LUA_PATH=${LUA_PATH}"
  PASS_REGULAR_EXPRESSION "0 files found in seed_corpus"
  FAIL_REGULAR_EXPRESSION "undefined"
)

file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/merge_corpus_in)
file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/merge_corpus_out)
file(WRITE ${CMAKE_CURRENT_BINARY_DIR}/merge_corpus_in/input "input")
add_test(
  NAME luzer_merge_corpus_test
  COMMAND ${LUA_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_options_2.lua
          -merge=1 merge_corpus_out merge_corpus_in
  WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
)
# Before the fix only the last corpus directory reached libFuzzer,
# and it printed "INFO: Merge requires two or more corpus dirs"
# and exited successfully without merging anything.
set_tests_properties(luzer_merge_corpus_test PROPERTIES
  ENVIRONMENT "LUA_CPATH=${LUA_CPATH};LUA_PATH=${LUA_PATH}"
  PASS_REGULAR_EXPRESSION "MERGE-OUTER: [0-9]+ new files"
  FAIL_REGULAR_EXPRESSION "Merge requires two or more corpus dirs"
)

file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/multi_corpus_a)
file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/multi_corpus_b)
add_test(
  NAME luzer_multiple_corpus_dirs_test
  COMMAND ${LUA_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_options_2.lua
          -runs=1 multi_corpus_a multi_corpus_b
  WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
)
# A single regex is used because PASS_REGULAR_EXPRESSION treats a list
# as alternatives. Both directories must be reported, in the given order.
set_tests_properties(luzer_multiple_corpus_dirs_test PROPERTIES
  ENVIRONMENT "LUA_CPATH=${LUA_CPATH};LUA_PATH=${LUA_PATH}"
  PASS_REGULAR_EXPRESSION
    "files found in multi_corpus_a.*files found in multi_corpus_b"
)

add_test(
  NAME luzer_options_seed_via_option_test
  COMMAND ${LUA_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_options_2.lua
          -runs=1 -seed=50
  WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
)
set_tests_properties(luzer_options_seed_via_option_test PROPERTIES
  ENVIRONMENT "LUA_CPATH=${LUA_CPATH};LUA_PATH=${LUA_PATH}"
  PASS_REGULAR_EXPRESSION "Seed: 50"
)

# Two flags and one corpus directory: the options table is longer than
# the corpus list, so a wrong stack slot would truncate argv.
add_test(
  NAME luzer_options_more_flags_than_corpora_test
  COMMAND ${LUA_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_options_2.lua
          -runs=1 -seed=50 seed_corpus
  WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
)
set_tests_properties(luzer_options_more_flags_than_corpora_test PROPERTIES
  ENVIRONMENT "LUA_CPATH=${LUA_CPATH};LUA_PATH=${LUA_PATH}"
  PASS_REGULAR_EXPRESSION "Seed: 50"
)

add_test(
  NAME luzer_options_jobs_test
  COMMAND ${LUA_EXECUTABLE} -e "a = 1"
          ${CMAKE_CURRENT_SOURCE_DIR}/test_options_2.lua
          -runs=10 -jobs=5
  WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
)
set_tests_properties(luzer_options_jobs_test PROPERTIES
  ENVIRONMENT "LUA_CPATH=${LUA_CPATH};LUA_PATH=${LUA_PATH}"
  PASS_REGULAR_EXPRESSION "Job 4 exited with exit code 0"
)

# The tests below set DISABLE_LUAJIT_METRICS, therefore metrics_print()
# always emits this exact message once per process. A literal dot is
# escaped to avoid matching an arbitrary character.
set(LUAJIT_METRICS_MESSAGE "LuaJIT metrics disabled\\.")
add_test(
  NAME luzer_options_jobs_metrics_test
  COMMAND ${LUA_EXECUTABLE}
          ${CMAKE_CURRENT_SOURCE_DIR}/test_luajit_friendly.lua
          -runs=100 -jobs=2
  WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
)
set_tests_properties(luzer_options_jobs_metrics_test PROPERTIES
  ENVIRONMENT "DISABLE_LUAJIT_METRICS=1;LUA_CPATH=${LUA_CPATH};LUA_PATH=${LUA_PATH}"
  FAIL_REGULAR_EXPRESSION "${LUAJIT_METRICS_MESSAGE}(.*\\n)*.*${LUAJIT_METRICS_MESSAGE}"
)

add_test(
  NAME luzer_options_fork_metrics_test
  COMMAND ${LUA_EXECUTABLE}
          ${CMAKE_CURRENT_SOURCE_DIR}/test_luajit_friendly.lua
          -runs=100 -fork=1
  WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
)
set_tests_properties(luzer_options_fork_metrics_test PROPERTIES
  ENVIRONMENT "DISABLE_LUAJIT_METRICS=1;LUA_CPATH=${LUA_CPATH};LUA_PATH=${LUA_PATH}"
  FAIL_REGULAR_EXPRESSION "${LUAJIT_METRICS_MESSAGE}(.*\\n)*.*${LUAJIT_METRICS_MESSAGE}"
)

add_test(
  NAME luzer_options_help_test
  COMMAND ${LUA_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_options_2.lua
          -help=1
)
set_tests_properties(luzer_options_help_test PROPERTIES
  ENVIRONMENT "LUA_CPATH=${LUA_CPATH};LUA_PATH=${LUA_PATH}"
  PASS_REGULAR_EXPRESSION "Usage:"
)

add_test(
  NAME luzer_options_dashes_test
  COMMAND ${LUA_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_options_2.lua
          -- -runs=1 seed_corpus
)
set_tests_properties(luzer_options_dashes_test PROPERTIES
  ENVIRONMENT "LUA_CPATH=${LUA_CPATH};LUA_PATH=${LUA_PATH}"
  PASS_REGULAR_EXPRESSION "Done [0-9] runs in [0-9] second;0 files found in seed_corpus"
)

# LuaJIT dumps traces with `-jdump`, but `-jdump` is implemented with
# `jit.attach()` on the "trace" event and luzer's LuaJIT metrics hooks
# replace that handler. So tracing is checked with disabled LuaJIT
# metrics, while the metrics themselves are checked by
# `luzer_luajit_metrics_test` below.
# A single regular expression is used because `PASS_REGULAR_EXPRESSION`
# treats a list of expressions as alternatives and requires only one of
# them to match. `.` matches newlines, so `.*` glues the trace messages
# together and forces all of them to be present.
string(CONCAT LUAJIT_FRIENDLY_TRACES_REGEX
  "---- TRACE [0-9]+ start test_luajit_friendly.lua:[0-9]+.*"
  "---- TRACE [0-9]+ stop -> loop.*"
  "---- TRACE [0-9]+ start [0-9]+/[0-9]+ test_luajit_friendly.lua:[0-9]+.*"
  "---- TRACE [0-9]+ stop -> return"
)
add_test(
  NAME luzer_luajit_friendly_test
  COMMAND ${LUA_EXECUTABLE} -jdump=is -Ohotloop=1
          ${CMAKE_CURRENT_SOURCE_DIR}/test_luajit_friendly.lua
          -runs=100
  WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
)
# luzer_luajit_friendly_test uses an internal LuaJIT module and
# for running this test for luzer module built with non-system
# LuaJIT then one should set environment variable LUA_PATH pointed
# to a directory with LuaJIT modules before running CMake
# configuration.
make_lua_path(LUA_PATH_WITH_USER_PATH
  PATHS
  $ENV{LUA_PATH}
  ${LUA_PATH}
)
set_tests_properties(luzer_luajit_friendly_test PROPERTIES
  ENVIRONMENT "LUA_CPATH=${LUA_CPATH};LUA_PATH=${LUA_PATH_WITH_USER_PATH};DISABLE_LUAJIT_METRICS=1"
  PASS_REGULAR_EXPRESSION "${LUAJIT_FRIENDLY_TRACES_REGEX}"
)

# A single regular expression is used to require the whole metrics
# report. `FAIL_REGULAR_EXPRESSION` rejects a repeated report, so the
# two properties together ensure that LuaJIT metrics are printed once.
string(CONCAT LUAJIT_METRICS_REGEX
  "Total number of recorded traces: [0-9]+\n"
  "Total number of aborted traces: [0-9]+\n"
  "Total number of exited traces: [0-9]+\n"
  "Total number of parsed functions: [0-9]+"
)
set(LUAJIT_METRICS_TWICE_REGEX
  "Total number of recorded traces: [0-9]+.*Total number of recorded traces:"
)
add_test(
  NAME luzer_luajit_metrics_test
  COMMAND ${LUA_EXECUTABLE} -Ohotloop=1
          ${CMAKE_CURRENT_SOURCE_DIR}/test_luajit_friendly.lua
          -runs=100
  WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
)
set_tests_properties(luzer_luajit_metrics_test PROPERTIES
  ENVIRONMENT "LUA_CPATH=${LUA_CPATH};LUA_PATH=${LUA_PATH_WITH_USER_PATH}"
  PASS_REGULAR_EXPRESSION "${LUAJIT_METRICS_REGEX}"
  FAIL_REGULAR_EXPRESSION "${LUAJIT_METRICS_TWICE_REGEX}"
)

add_test(
  NAME luzer_luajit_without_metrics_test
  COMMAND ${LUA_EXECUTABLE} -Ohotloop=1
          ${CMAKE_CURRENT_SOURCE_DIR}/test_luajit_friendly.lua
          -runs=100
  WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
)
string(JOIN ";" TEST_ENVIRONMENT
  "LUA_CPATH=${LUA_CPATH}"
  "LUA_PATH=${LUA_PATH}"
  DISABLE_LUAJIT_METRICS=1
)
set_tests_properties(luzer_luajit_without_metrics_test PROPERTIES
  ENVIRONMENT "${TEST_ENVIRONMENT}"
  PASS_REGULAR_EXPRESSION "LuaJIT metrics disabled."
)

if (NOT LUAJIT_FRIENDLY_MODE)
  set_tests_properties(luzer_luajit_friendly_test PROPERTIES DISABLED TRUE)
  set_tests_properties(luzer_luajit_metrics_test PROPERTIES DISABLED TRUE)
  set_tests_properties(luzer_luajit_without_metrics_test PROPERTIES DISABLED TRUE)
endif()

add_test(
  NAME luzer_custom_mutator_example
  COMMAND ${LUA_EXECUTABLE} "${PROJECT_SOURCE_DIR}/examples/example_custom_mutator.lua"
  WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
)
set_tests_properties(luzer_custom_mutator_example PROPERTIES
  ENVIRONMENT "LUA_CPATH=${LUA_CPATH};LUA_PATH=${LUA_PATH}"
  PASS_REGULAR_EXPRESSION "example_custom_mutator.lua:19: assert has triggered"
)

add_test(
  NAME luzer_basic_example
  COMMAND ${LUA_EXECUTABLE} "${PROJECT_SOURCE_DIR}/examples/example_basic.lua"
  WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
)
set_tests_properties(luzer_basic_example PROPERTIES
  ENVIRONMENT "LUA_CPATH=${LUA_CPATH};LUA_PATH=${LUA_PATH}"
  PASS_REGULAR_EXPRESSION "example_custom_mutator.lua:19: assert has triggered"
  DISABLED True
)
add_test(
  NAME luzer_hook_test
  COMMAND ${LUA_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_hook.lua -runs=1
  WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
)
set_tests_properties(luzer_hook_test PROPERTIES
  ENVIRONMENT "LUA_CPATH=${LUA_CPATH};LUA_PATH=${LUA_PATH}"
  PASS_REGULAR_EXPRESSION "test_hook.lua:19"
)

macro(generate_luac_lib name cflags)
  add_library(${name} SHARED luac.c test_lib.c)
  target_include_directories(${name} PRIVATE ${LUA_INCLUDE_DIR})
  target_link_libraries(${name} PRIVATE
    ${LUA_LIBRARIES}
    ${FUZZER_NO_MAIN_LIBRARY}
    -fsanitize=address
    -lstdc++
  )
  set_target_properties(${name} PROPERTIES PREFIX "")
  target_compile_options(${name} PRIVATE
    -fsanitize=fuzzer-no-link
    -DLIB_NAME=${name}
    # There is an expected overflow in a buffer passed to memset()
    # in test_lib.c, Clang compiler reports this as an error and
    # it breaks building. The option below prevents compiler error.
    -Wno-builtin-memcpy-chk-size
    "${cflags}"
  )
endmacro()

generate_luac_lib(luac "")
generate_luac_lib(luac_asan "-fsanitize=address;-O0;-D_FORTIFY_SOURCE=0;-Wno-macro-redefined")
generate_luac_lib(luac_ubsan "-fsanitize=undefined;-O0;-D_FORTIFY_SOURCE=0;-Wno-macro-redefined")

macro(generate_luac_test name env_vars pass_regex)
  add_test(NAME ${name}
    COMMAND ${LUA_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/test_luac.lua"
            -runs=10
    WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
  )
  set_tests_properties(${name} PROPERTIES
    ENVIRONMENT "${env_vars};DYLD_INSERT_LIBRARIES=${ASAN_LIBRARY_PATH}"
    PASS_REGULAR_EXPRESSION ${pass_regex}
  )
endmacro()

list(APPEND TEST_ENV
  "LUA_CPATH=${LUA_CPATH};"
  "LUA_PATH=${LUA_PATH};"
)

set(ASAN_DSO_PATH ${PROJECT_BINARY_DIR}/luzer/${ASAN_DSO})
set(UBSAN_DSO_PATH ${PROJECT_BINARY_DIR}/luzer/${UBSAN_DSO})
set(UBSAN_CXX_DSO_PATH ${PROJECT_BINARY_DIR}/luzer/${UBSAN_CXX_DSO})

generate_luac_test(luzer_luac
  "${TEST_ENV};LIB_NAME=luac"
  "Hello, Lua!"
)
generate_luac_test(luzer_luac_asan
  "${TEST_ENV};LD_PRELOAD=${ASAN_DSO_PATH};LIB_NAME=luac_asan"
  "Hello, Lua!"
)
generate_luac_test(luzer_luac_ubsan
  "${TEST_ENV};LD_PRELOAD=${UBSAN_DSO_PATH};LIB_NAME=luac_ubsan"
  "Hello, Lua!"
)
string(JOIN ";" TEST_ENVIRONMENT
  "${TEST_ENV}"
  LD_PRELOAD=${ASAN_DSO_PATH}
  LIB_NAME=luac_asan
  ERR_INJECTION=HEAP_BUFFER_OVERFLOW
  ASAN_OPTIONS=${ASAN_OPTIONS}
)
generate_luac_test(luzer_luac_asan_heap_buffer_overflow
  "${TEST_ENVIRONMENT}"
  "AddressSanitizer: heap-buffer-overflow"
)
string(JOIN ";" TEST_ENVIRONMENT
  "${TEST_ENV}"
  LD_PRELOAD=${ASAN_DSO_PATH}
  LIB_NAME=luac_asan
  ERR_INJECTION=STACK_BUFFER_OVERFLOW
  ASAN_OPTIONS=${ASAN_OPTIONS}
)
generate_luac_test(luzer_luac_asan_stack_buffer_overflow
  "${TEST_ENVIRONMENT}"
  "AddressSanitizer: stack-buffer-overflow"
)
string(JOIN ";" TEST_ENVIRONMENT
  "${TEST_ENV}"
  LD_PRELOAD=${ASAN_DSO_PATH}
  LIB_NAME=luac_asan
  ERR_INJECTION=DYNAMIC_STACK_BUFFER_OVERFLOW
  ASAN_OPTIONS=${ASAN_OPTIONS}
)
generate_luac_test(luzer_luac_asan_dynamic_stack_buffer_overflow
  "${TEST_ENVIRONMENT}"
  "AddressSanitizer: dynamic-stack-buffer-overflow"
)
string(JOIN ";" TEST_ENVIRONMENT
  "${TEST_ENV}"
  LD_PRELOAD=${ASAN_DSO_PATH}
  LIB_NAME=luac_asan
  ERR_INJECTION=GLOBAL_BUFFER_OVERFLOW
  ASAN_OPTIONS=${ASAN_OPTIONS}
)
generate_luac_test(luzer_luac_asan_global_buffer_overflow
  "${TEST_ENVIRONMENT}"
  "AddressSanitizer: global-buffer-overflow"
)
string(JOIN ";" TEST_ENVIRONMENT
  "${TEST_ENV}"
  LD_PRELOAD=${ASAN_DSO_PATH}
  LIB_NAME=luac_asan
  ERR_INJECTION=MEMSET_BUFFER_OVERFLOW
  ASAN_OPTIONS=${ASAN_OPTIONS}
)
generate_luac_test(luzer_luac_asan_memset_buffer_overflow
  "${TEST_ENVIRONMENT}"
  "AddressSanitizer: global-buffer-overflow"
)
string(JOIN ";" TEST_ENVIRONMENT
  "${TEST_ENV}"
  LD_PRELOAD=${ASAN_DSO_PATH}
  LIB_NAME=luac_asan
  ERR_INJECTION=MEMCPY_BUFFER_OVERFLOW
  ASAN_OPTIONS=${ASAN_OPTIONS}
)
generate_luac_test(luzer_luac_asan_memcpy_buffer_overflow
  "${TEST_ENVIRONMENT}"
  "AddressSanitizer: global-buffer-overflow"
)
string(JOIN ";" TEST_ENVIRONMENT
  "${TEST_ENV}"
  LD_PRELOAD=${UBSAN_DSO_PATH}
  LIB_NAME=luac_ubsan
  ERR_INJECTION=NULL_POINTER_DEREF
)
generate_luac_test(luzer_luac_ubsan_null_pointer_deref
  "${TEST_ENVIRONMENT}"
  "runtime error: load of null pointer of type"
)

macro(generate_testlib name cflags)
  add_library(${name} SHARED test_lib.c)
  target_include_directories(${name} PRIVATE ${LUA_INCLUDE_DIR})
  target_link_libraries(${name} PRIVATE
    ${FUZZER_NO_MAIN_LIBRARY}
    -fsanitize=address
    -lstdc++
  )
  target_compile_options(${name} PRIVATE
    -fsanitize=fuzzer-no-link
    # There is an expected overflow in a buffer passed to memset()
    # in test_lib.c, Clang compiler reports this as an error and
    # it breaks building. The option below prevents compiler error.
    -Wno-builtin-memcpy-chk-size
    "${cflags}"
  )
endmacro()

generate_testlib(testlib "")
generate_testlib(testlib_asan "-fsanitize=address;-O0;-D_FORTIFY_SOURCE=0;-Wno-macro-redefined")
generate_testlib(testlib_ubsan "-fsanitize=undefined;-O0;-D_FORTIFY_SOURCE=0;-Wno-macro-redefined")

macro(generate_ffi_test name env_vars pass_regex)
  add_test(
    NAME ${name}
    COMMAND ${LUA_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/test_ffi.lua"
            -runs=10
    WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
  )
  set_tests_properties(${name} PROPERTIES
    ENVIRONMENT "${env_vars};DYLD_INSERT_LIBRARIES=${ASAN_LIBRARY_PATH}"
    PASS_REGULAR_EXPRESSION ${pass_regex}
  )
endmacro()

list(APPEND TEST_ENV
  "LD_LIBRARY_PATH=${CMAKE_CURRENT_BINARY_DIR};"
)
if (LUA_HAS_JIT)
  generate_ffi_test(luzer_ffi
    "${TEST_ENV};FFI_LIB_NAME=testlib${CMAKE_SHARED_LIBRARY_SUFFIX}"
    "Done 10 runs in 0 second"
  )
  string(JOIN ";" TEST_ENVIRONMENT
    "${TEST_ENV}"
    LD_PRELOAD=${ASAN_DSO_PATH}
    FFI_LIB_NAME=testlib_asan${CMAKE_SHARED_LIBRARY_SUFFIX}
  )
  # XXX: Memory leak in FDP is expected on Linux, should be fixed
  # in [1].
  # 1. https://github.com/ligurio/luzer/issues/52
  set(PASS_PATTERN "LeakSanitizer: detected memory leaks")
  if(CMAKE_SYSTEM_NAME STREQUAL "Darwin")
    set(PASS_PATTERN "Done 10 runs in 0 second")
  endif()
  generate_ffi_test(luzer_ffi_asan
    "${TEST_ENVIRONMENT}"
    ${PASS_PATTERN}
  )
  string(JOIN ";" TEST_ENVIRONMENT
    "${TEST_ENV}"
    LD_PRELOAD=${UBSAN_DSO_PATH}
    FFI_LIB_NAME=testlib_ubsan${CMAKE_SHARED_LIBRARY_SUFFIX}
  )
  generate_ffi_test(luzer_ffi_ubsan
    "${TEST_ENVIRONMENT}"
    "Done 10 runs in 0 second"
  )
  string(JOIN ";" TEST_ENVIRONMENT
    "${TEST_ENV}"
    LD_PRELOAD=${ASAN_DSO_PATH}
    FFI_LIB_NAME=testlib_asan${CMAKE_SHARED_LIBRARY_SUFFIX}
    ERR_INJECTION=HEAP_BUFFER_OVERFLOW
    ASAN_OPTIONS=${ASAN_OPTIONS}
  )
  generate_ffi_test(luzer_ffi_asan_heap_overflow
    "${TEST_ENVIRONMENT}"
    "AddressSanitizer: heap-buffer-overflow"
  )
  string(JOIN ";" TEST_ENVIRONMENT
    "${TEST_ENV}"
    LD_PRELOAD=${UBSAN_DSO_PATH}
    FFI_LIB_NAME=testlib_ubsan${CMAKE_SHARED_LIBRARY_SUFFIX}
    ERR_INJECTION=NULL_POINTER_DEREF
    ASAN_OPTIONS=${ASAN_OPTIONS}
  )
  generate_ffi_test(luzer_ffi_ubsan_null_pointer_deref
    "${TEST_ENVIRONMENT}"
    "runtime error: load of null pointer of type"
  )
endif()
