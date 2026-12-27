local luzer = require("luzer")

-- libFuzzer reports a timeout from its SIGALRM handler and calls
-- `__sanitizer_print_stack_trace()`, which luzer defines to report
-- the Lua frames the fuzz target was running. The sleep is longer
-- than the `-timeout` passed by the test, so the report is produced
-- while `slow_function()` is on the Lua stack.
local function slow_function()
    os.execute("sleep 5")
end

local function TestOneInput(_)
    slow_function()
end

luzer.Fuzz(TestOneInput)
