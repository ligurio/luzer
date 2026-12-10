## API

### Fuzzing functions

The `luzer` module provides a function `Fuzz()`.

`Fuzz(test_one_input, [custom_mutator, [args]])` starts the fuzzer.
This function does not return.

Function accepts following arguments:

- `test_one_input` is a fuzzer's entry point (equivalent to `LLVMFuzzerTestOneInput`), it
  is a function that must take a single string argument. This will be repeatedly
  invoked with a single string container.
- `custom_mutator` (optional) defines a custom mutator function
  (equivalent to `LLVMFuzzerCustomMutator`). Default is `nil`.
- `args` (optional) is a table with arguments: the process arguments to pass to the
  fuzzer. Field `corpus` specifies a path to a directory with seed corpus, see a
  list with other options in the [libFuzzer documentation][libfuzzer-options-url].
  Default is an empty table.

Positional command-line arguments are treated as paths to corpus directories.
Like in libFuzzer, more than one directory can be passed, and their order is
preserved: in merge mode (`-merge=1 NEW_CORPUS OLD_CORPUS`) the first directory
is the output one. When at least one corpus directory is passed on the command
line, the `corpus` field of the `args` table and the `-corpus` command-line flag
are ignored; otherwise they are used as a fallback corpus directory.

It may be desirable to reject some inputs, i.e. to not add them to the corpus.
For example, when fuzzing an API consisting of parsing and other logic, one may
want to allow only those inputs into the corpus that parse successfully. If the
fuzz target returns `-1` on a given input, `luzer` will not add that input top
the corpus, regardless of what coverage it triggers.

The `luzer` module provides a table `path` with paths
to shared libraries with libFuzzer and sanitizers.

```
> luzer.path
---
- ubsan: <path>/libfuzzer_with_ubsan.so
  asan: <path>/libfuzzer_with_asan.so
```

The shared libraries whose paths are provided by `luzer.path` are required for
running tests for C libraries instrumented by sanitizers. These shared
libraries must be loaded using `LD_PRELOAD`:

```
LD_PRELOAD=$(luajit -e "print(require('luzer').path.asan)") luajit examples/example_basic.lua
```

The reason is the following: certain code coverage symbols exported by
libFuzzer are also exported by ASan and UBSan. Normally, this isn't a problem,
because ASan/UBSan export them as weak symbols - libFuzzer's symbols take
precedence. However, when ASan/UBSan are preloaded and libFuzzer is loaded as
part of a shared library, the weak symbols are loaded first. This causes code
coverage information to be sent to ASan/UBSan, not libFuzzer.

Beware, source code in C libraries may have known flaws that will trigger
sanitizers. And it is sometimes useful to tell sanitizers to instrument only
a subset of the functions in your target without modifying source files. With
`-fsanitize-coverage-allowlist=allowlist.txt` and
`-fsanitize-coverage-ignorelist=blocklist.txt`, you can specify
such a subset through the combination of an allowlist and a blocklist.

### Structure-Aware Fuzzing

`luzer` is based on a coverage-guided mutation-based fuzzer (LibFuzzer). It has
the advantage of not requiring any grammar definition for generating inputs,
making its setup easier. The disadvantage is that it will be harder for the
fuzzer to generate inputs for code that parses complex data types. Often the
inputs will be rejected early, resulting in low coverage. For solving this
issue `luzer` offers `FuzzedDataProvider` and two functions to customize the
mutation strategy which is especially useful when fuzzing functions that
require structured input.

Often, a `bytes` object is not convenient input to your code being fuzzed.
Similar to libFuzzer, luzer provides a `FuzzedDataProvider` that can simplify the
task of creating a fuzz target by translating the raw input bytes received from
the fuzzer into useful primitive Lua types.

You can construct the `FuzzedDataProvider` with:

```lua
local fdp = luzer.FuzzedDataProvider(input_bytes)
```

The `FuzzedDataProvider` then supports the following functions:

- `consume_string(max_length)` - consume a string with length in the range `[0,
  max_length]`. When it runs out of input data, returns what remains of the input.
- `consume_strings(max_length, count)` - consume a table with `count` strings with
  length in the range `[0, max_length]`.
- `consume_integer(min, max)` - consume a signed integer with size in the range
  `[min, max]`.
- `consume_integers(min, max, count)` - consume a table of `count` integers in the
  range `[min, max]`.
- `consume_number(min, max)` - consume a floating-point value in the range
  `[min, max]`.
- `consume_numbers(min, max, count)` - consume a table of `count` floats in the
  range `[min, max]`. If there's no input data left, returns `min`. Note that
  `min` must be less than or equal to `max`.
- `consume_boolean()` - consume either `true` or `false`, or `false` when no
  data remains.
- `consume_booleans(count)` - consume a table of `count` booleans.
- `consume_probability()` - consume a floating-point value in the range `[0, 1]`.
  If there's no input data left, always returns 0.
- `remaining_bytes()` - returns the number of unconsumed bytes in the fuzzer
  input.
- `oneof()` - returns a random element in the specified Lua array and it's index.
   With empty table `oneof()` returns a `nil` value.

Examples:

```lua
> luzer = require("luzer")
> fdp = luzer.FuzzedDataProvider(string.rep("A", 10^9))
> fdp:consume_boolean()
true
> fdp:consume_string(2, 10)
AAAAAAAAA
```

### Custom mutators

A custom mutator is a function `custom_mutator(data, size, max_size, seed)`
that returns the mutated input as a string of at most `max_size` bytes.

There is no way to report an error from a custom mutator to libFuzzer:
`LLVMFuzzerCustomMutator()` returns the size of the mutated input and nothing
else, and libFuzzer cannot handle an error raised by the mutator. Terminating
the process is the only way to hand the error over, and that turns a bug in the
fuzzing harness into a fuzzer crash, which is especially undesirable in
OSS-Fuzz. So when the mutator raises an error, returns a value that is not a
string, or returns more than `max_size` bytes, the input is left unmutated and
the failure is reported on stderr instead:

```
ERROR: luzer: custom mutator failed: example.lua:5: broken mutator
ERROR: luzer: the input is left unmutated, further failures are not reported.
```

The mutator runs on every execution, so only the first failure is reported.
Fuzzing goes on with the unmutated input, which is why a broken mutator looks
like a run that makes no progress: check stderr for the message above.

Learn more about grammar-based fuzzing in the
[documentation](grammar_based_fuzzing.md).

[libfuzzer-options-url]: https://llvm.org/docs/LibFuzzer.html#options
