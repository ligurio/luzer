local luzer = require("luzer")

-- The target rejects every input it is given. LibFuzzer adds an
-- input to the corpus only when the target returns 0, so the corpus
-- stays empty for the whole run and libFuzzer reports that.
local function TestOneInput(_)
    return -1
end

local args = {
    runs = 10,
    max_len = 32,
}
luzer.Fuzz(TestOneInput, nil, args)
