# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Integration with libFuzzer's `LLVMFuzzerTestOneInput()`.
- Integration with libFuzzer's `LLVMFuzzerCustomMutator()`.
- Integration with libFuzzer's `FuzzedDataProvider`.
- Examples with tests.
- Documentation with usecases, API etc.
- Support command-line options.
- Method `oneof()` in FuzzedDataProvider.
- Support LuaJIT library in a build system (#46).
- Support LuaJIT-friendly mode (#22).
- Support LuaCov.
- Support Address and UndefinedBehaviour sanitizers.
- Support LuaJIT metrics.
- Support OSS Fuzz environment (#73).
- Support for building on Ubuntu 24.04 AArch64 (ARM64).
- Support for building on macOS ARM64.
- Add `ENABLE_LUAJIT`, `LUAJIT_FRIENDLY_MODE` and `OSS_FUZZ`
  variables to the rockspec.
- Support for building on i386 (#83).
- Testing with PUC Rio Lua 5.5.
- Nix flake.

### Changed

- Disable coverage instrumentation of internal functions (#11).
- Add missed newlines to messages.
- Rename `_VERSION` to a `_LUZER_VERSION`.
- Use `lua_Number` in FDP methods `consume_number()` and
  `consume_numbers()` instead `double`.
- Method `oneof()` in FuzzedDataProvider returns an item's index
  as a second value.
- Rename CMake option `LUA_LIBRARIES` to `CMAKE_LUA_LIBRARIES` and
  `LUA_INCLUDE_DIR` to `CMAKE_LUA_INCLUDE_DIR`.

### Fixed

- Fix searching Clang RT.
- Stack overflow due to recursive traceback calls.
- Fix a crash due to incorrect `argv` building (#13).
- Fix parsing command-line flags (#23).
- Multiple initialization of the FDP metatable.
- Building the project using luarocks (#4).
- Installation using luarocks (#27).
- Running with libFuzzer option `-jobs` (#32).
- Integer overflow in `consume_integer()` and `consume_integers()`
  functions (#29).
- Segmentation fault on tracing Lua source code (#18).
- Arguments order in `consume_integers()` and `consume_numbers()` (#44).
- Arguments checking in `Fuzz()` (#41).
- A memory leak in a Lua-based implementation of `TestOneInput()`.
- An initial buffer size in FuzzedDataProvider.
- Search of the archiver tool (`ar`) in the OSS Fuzz environment.
- An error when Clang couldn't find the library.
- A possible corruption on copying library (#91).
- A crash due to incorrect use of signal handler (#40).
- Lua coverage was never passed to libFuzzer, so fuzzing ran without
  feedback (#12).
- Metrics printed in every child process with libFuzzer options
  `-fork`/`-jobs` (#89).
- All but the last corpus directory passed on the command-line
  were dropped, which broke libFuzzer merge mode
  (`-merge=1 NEW_CORPUS OLD_CORPUS`) and, as a result, corpus
  pruning and corpus backups in OSS-Fuzz (google/oss-fuzz#14859).
- Use-after-free of the input passed to `FuzzedDataProvider()`:
  the provider now keeps its own copy of the bytes, so a temporary
  input string collected before the first consume call no longer
  leaves the provider reading freed memory.
- The custom mutator shim freed the buffer owned by libFuzzer and
  returned a pointer into a Lua string instead of copying the
  mutated bytes into that buffer, and called the Lua mutator with
  the wrong argument count (#110). A mutator that raises an error,
  returns a non-string or returns more than `max_size` bytes no
  longer raises a Lua error from the callback: libFuzzer has no way
  to handle one. The input is left unmutated, its own size is
  returned and the failure is reported on stderr once.
