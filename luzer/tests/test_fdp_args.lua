local luzer = require("luzer")

-- The `count` and `max_length` arguments of the provider methods
-- are converted to an unsigned length, so a negative value has to
-- be rejected here instead of becoming a huge bound: the documented
-- range of `consume_string()` is [0, max_length] and the table
-- methods return `count` entries.
local INPUT = string.rep("A", 32)
local NEG_COUNT = "count must be greater than or equal to zero"
local NEG_LENGTH = "max_length must be greater than or equal to zero"

local function check_rejected(expected, method, ...)
    local fdp = luzer.FuzzedDataProvider(INPUT)
    local ok, err = pcall(fdp[method], fdp, ...)
    assert(ok == false,
           ("%s() accepted a negative argument"):format(method))
    assert(type(err) == "string" and err:find(expected, 1, true) ~= nil,
           ("%s(): unexpected error %s"):format(method, tostring(err)))
end

check_rejected(NEG_LENGTH, "consume_string", -1)
check_rejected(NEG_COUNT, "consume_strings", -1, 3)
check_rejected(NEG_LENGTH, "consume_strings", 2, -1)
check_rejected(NEG_COUNT, "consume_booleans", -2)
check_rejected(NEG_COUNT, "consume_numbers", 1, 10, -2)
check_rejected(NEG_COUNT, "consume_integers", 1, 10, -2)

-- Zero and positive arguments are unchanged.
local fdp = luzer.FuzzedDataProvider(INPUT)
assert(fdp:consume_string(0) == "")
assert(#fdp:consume_strings(0, 4) == 0)
assert(#fdp:consume_booleans(0) == 0)
assert(fdp:remaining_bytes() == #INPUT)
assert(fdp:consume_string(4) == "AAAA")

print("Success!")
