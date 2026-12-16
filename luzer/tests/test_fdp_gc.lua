local luzer = require("luzer")

-- A reproducer for the double free of a `FuzzedDataProvider`.
--
-- `fdp_metatable_init()` used to make the metatable its own
-- `__index` table and register every entry of `methods[]` on it,
-- `__gc` among them, so the finalizer `close()` was reachable from
-- Lua as an ordinary provider method. Calling it runs
-- `delete lfdp->fdp` while the userdata is still alive and
-- reachable, and the collector finalizes the same userdata
-- afterwards, deleting the provider a second time.
--
-- The provider below is destroyed with no live reference left, so
-- a fixed build frees it exactly once and the script runs to the
-- end. On the bug the explicit call frees the provider first and
-- the collection frees it again, which the sanitizer in the
-- preloaded DSO reports as a double free.

local fdp = luzer.FuzzedDataProvider("ABCD")
local finalizer = fdp.__gc

if finalizer ~= nil then
    print("__gc is reachable as a provider method")
    finalizer(fdp)
end

fdp = nil
-- The first cycle runs the finalizer, the second one collects the
-- userdata itself.
collectgarbage("collect")
collectgarbage("collect")

print("provider destroyed once")
