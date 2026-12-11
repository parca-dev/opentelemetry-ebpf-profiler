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
-- through a side trace that keeps enough values live to spill, even with
-- arm64's 32 FP registers.
function scenarios.sidetrace()
  local function work(n)
    io.stderr:write(debug.traceback("stack for " .. scenario .. "/" .. mode), "\n")
    io.stderr:flush()
    local a, b, c, d = 1.5, 2.5, 3.5, 4.5
    local i = 0
    while true do
      i = i + 1
      if i > 1000 then
        local p1, p2, p3, p4, p5, p6, p7, p8 = a*b, b*c, c*d, d*a, a+n, b+n, c+n, d+n
        local q1, q2, q3, q4, q5, q6, q7, q8 = p1*p2, p2*p3, p3*p4, p4*p5, p5*p6, p6*p7, p7*p8, p8*p1
        local r1, r2, r3, r4, r5, r6, r7, r8 = q1+p3, q2+p4, q3+p5, q4+p6, q5+p7, q6+p8, q7+p1, q8+p2
        local s1, s2, s3, s4, s5, s6, s7, s8 = r1*q4, r2*q5, r3*q6, r4*q7, r5*q8, r6*q1, r7*q2, r8*q3
        local t1, t2, t3, t4, t5, t6, t7, t8 = s1+r5, s2+r6, s3+r7, s4+r8, s5+r1, s6+r2, s7+r3, s8+r4
        a = (p1 + p2 + p3 + p4 + p5 + p6 + p7 + p8 + q1 + q2 + q3 + q4 + q5 + q6 + q7 + q8) % 29
        b = (r1 + r2 + r3 + r4 + r5 + r6 + r7 + r8 + s1 + s2 + s3 + s4 + s5 + s6 + s7 + s8) % 31
        c = (t1 * p1 + t2 * p2 + t3 * p3 + t4 * q1 + t5 * q2 + t6 * r1 + t7 * s1 + t8 * s2) % 37
        d = (t1 * p4 + t2 * p5 + t3 * p6 + t4 * q4 + t5 * q5 + t6 * q6 + t7 * r7 + t8 * s8) % 41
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
