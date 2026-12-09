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

-- Spin in JIT code that alternates between a root trace and a side trace
-- that needs a larger stack adjustment than the root. The root trace is
-- recorded on the cheap path; once i passes 1000 every iteration leaves it
-- through a side trace that keeps enough values live to spill.
function scenarios.sidetrace()
  local function work(n)
    io.stderr:write(debug.traceback("stack for " .. scenario .. "/" .. mode), "\n")
    io.stderr:flush()
    local a, b, c, d = 1.5, 2.5, 3.5, 4.5
    local i = 0
    while true do
      i = i + 1
      if i > 1000 then
        local p1, p2, p3, p4, p5, p6 = a*b, b*c, c*d, d*a, a+n, b+n
        local q1, q2, q3, q4, q5, q6 = p1*p2, p2*p3, p3*p4, p4*p5, p5*p6, p6*p1
        local r1, r2, r3, r4, r5, r6 = q1+p3, q2+p4, q3+p5, q4+p6, q5+p1, q6+p2
        local s1, s2, s3, s4, s5, s6 = r1*q4, r2*q5, r3*q6, r4*q1, r5*q2, r6*q3
        a = (p1 + p2 + p3 + p4 + p5 + p6 + q1 + q2 + q3 + q4 + q5 + q6) % 29
        b = (r1 + r2 + r3 + r4 + r5 + r6 + s1 + s2 + s3 + s4 + s5 + s6) % 31
        c = (s1 * p1 + s2 * p2 + s3 * p3 + s4 * q1 + s5 * q2 + s6 * r1) % 37
        d = (r1 * p4 + r2 * p5 + r3 * p6 + r4 * q4 + r5 * q5 + r6 * q6) % 41
      else
        a = (a + b) % 29
      end
      counter = a + b + c + d
    end
  end
  work(3)
end

local function main()
  scenarios[scenario]()
end
main()
