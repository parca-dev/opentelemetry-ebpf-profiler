-- Spins forever in a known call stack so a coredump can be taken with
-- `coredump new`. The first argument selects the scenario, the second
-- turns the JIT on or off ("jit" or "nojit", default "nojit").
--
--   luajit stacks.lua cfunc nojit
--
-- The expected stack is printed to stderr with debug.traceback() before
-- spinning, for comparison with the coredump test output.

local scenario, mode = arg[1] or "cfunc", arg[2] or "nojit"
if mode == "nojit" then jit.off() else jit.on() end

local counter = 0
local function spin()
  io.stderr:write(debug.traceback("stack for " .. scenario .. "/" .. mode), "\n")
  io.stderr:flush()
  while true do
    counter = counter + 1
  end
end

local scenarios = {}

-- Lua -> pcall (fast function) -> Lua -> table.sort (C) -> comparator.
function scenarios.cfunc()
  local function mid()
    table.sort({2, 1}, function(a, b)
      spin()
      return a < b
    end)
  end
  pcall(mid)
end

-- Spin inside a coroutine resumed from Lua.
function scenarios.coroutine()
  local co = coroutine.wrap(function()
    local function inner() spin() end
    inner()
  end)
  co()
end

-- The leaf is a vararg function.
function scenarios.vararg()
  local function va(...)
    local n = select("#", ...)
    counter = n
    while true do
      counter = counter + 1
    end
  end
  va(1, 2, 3)
end

-- Method and field calls.
function scenarios.method()
  local obj = {}
  function obj:run() spin() end
  local lib = {}
  function lib.call(o) o:run() end
  lib.call(obj)
end

local function main()
  scenarios[scenario]()
end
main()
