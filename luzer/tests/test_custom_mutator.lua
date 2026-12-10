local luzer = require("luzer")

-- Regression test for `LLVMFuzzerCustomMutator()`. The shim used
-- to free the buffer owned by libFuzzer and return a pointer into
-- a Lua string instead of copying the mutated bytes into that
-- buffer, so the mutated input never reached the target.
--
-- The mode is taken from the environment, because the command
-- line is reserved for libFuzzer flags.
local mode = os.getenv("LUZER_MUTATOR_MODE")

-- Once a custom mutator is registered libFuzzer mutates with that
-- one only, so an input made of this byte alone can only come
-- from the mutator. That holds for the `ok` mode alone: when the
-- mutator fails the input is left unmutated and libFuzzer falls
-- back to generating inputs itself, and a short run of this byte
-- is well within its reach.
local FILL = "Z"

local mutators = {
    -- The mutated bytes must reach the target and the buffer must
    -- stay usable for every later execution. `max_size` is what
    -- libFuzzer allows for this execution, so the result fits
    -- whatever the current limit is.
    ok = function(_, _, max_size)
        return string.rep(FILL, max_size)
    end,
    -- An error raised by the mutator must not longjmp across
    -- libFuzzer's frames and must not stop the run.
    error = function()
        error("broken mutator")
    end,
    -- A result larger than `max_size` must not be written to the
    -- buffer.
    oversized = function(_, _, max_size)
        return string.rep("A", max_size + 1)
    end,
}

local mutator = mutators[mode]
assert(mutator ~= nil, ("unknown mode: %s"):format(tostring(mode)))

local function TestOneInput(buf)
    if mode == "ok" and #buf > 0 and buf == string.rep(FILL, #buf) then
        assert(nil, "the target received the mutated input")
    end
    return
end

local opts = {
    max_len = 64,
    seed = 1,
}
luzer.Fuzz(TestOneInput, mutator, opts)
