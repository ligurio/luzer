local luzer = require("luzer")

-- `Fuzz()` must reject an option name that is not a string and an
-- option value that is neither a string nor a number before `argv`
-- is allocated, see https://github.com/ligurio/luzer/issues/117.
-- Each case is a test of its own, because without the fix the
-- process either aborts in `free_argv()` or segfaults in
-- `luaL_fuzz()` instead of raising a Lua error.
local cases = {
    -- An array entry in the options table becomes an integer
    -- option name in `build_flags()`.
    name = {
        args = { "max_len=64" },
        err = "option name is not a string",
    },
    value = {
        args = { max_len = {} },
        err = 'option "max_len" is not a string or a number',
    },
}

local case_name = os.getenv("OPTION_CASE")
local case = cases[case_name]
assert(case ~= nil, ("unknown OPTION_CASE %q"):format(case_name or ""))

local ok, err = pcall(luzer.Fuzz, function() end, nil, case.args)
assert(ok == false)
assert(err:match(case.err) ~= nil, err)

print("Success!")
