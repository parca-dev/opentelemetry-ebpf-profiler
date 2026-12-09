-- Emits ground truth from LuaJIT itself for the Go proto reader.
jit.off()
local util = require("jit.util")
local out = {}
local function emit(...) out[#out+1] = table.concat({...}, "\t") end

local tests = {}
local function T(name, f) tests[#tests+1] = {name, f} end

-- Lines matter: one call per line so the hook can be matched by line.
local M = {}
function M.foo() end
function M:bar() end
M.sub = { baz = function() end }
local function helper() end
local up = function() end
gfn = function() end
local mt = { __add = function() return 0 end, __index = function() return 0 end,
  __call = function() end, __concat = function() return "" end,
  __len = function() return 0 end, __eq = function() return true end,
  __lt = function() return true end, __unm = function() return 0 end }

T("calls", function(a, ...)
  gfn()
  helper()
  M.foo()
  M:bar()
  M.sub.baz()
  string.format("%d", 1)
  local t = M
  t.foo()
  t:bar()
  local s = "x"
  s:upper()
  up()
  local h = helper
  h()
  for _ in pairs({}) do end
  for i = 1, 2 do
    helper()
  end
  select("#", ...)
  return helper()
end)

T("meta", function()
  local o = setmetatable({}, mt)
  local _ = o + 1
  local _ = o.missing
  o()
  local _ = o .. "x"
  local _ = -o
  local _ = o < o
  return 0
end)

T("vararg", function(...)
  local a, b = ...
  helper(a, b)
  return ...
end)

-- numline >= 256 and >= 65536 to exercise 16 and 32 bit lineinfo.
for _, n in ipairs({300, 70000}) do
  local src = "return function()\n helper()\n" .. string.rep("\n", n) .. " helper()\nend"
  local f = assert(loadstring(src, "=big" .. n))
  setfenv(f, setmetatable({helper = helper}, {__index = _G}))
  T("big" .. n, f())
end

-- Stripped bytecode: no debug info.
T("stripped", loadstring(string.dump(tests[1][2], true), "=stripped"))
T("stripped_noname", loadstring(string.dump(tests[3][2], true)))
T("dbg_noname", loadstring(string.dump(tests[3][2])))

local record = {}
local current
local function hook()
  local info = debug.getinfo(2, "n")
  local caller = debug.getinfo(3, "fl")
  if caller and caller.func == current and info then
    emit("N", record.name, caller.currentline, info.name or "", info.namewhat or "")
  end
end

for _, t in ipairs(tests) do
  local name, f = t[1], t[2]
  local fi = util.funcinfo(f)
  emit("F", name, tostring(f):match("0x%x+"), fi.bytecodes, fi.linedefined or -1)
  for pc = 0, fi.bytecodes do
    local pi = util.funcinfo(f, pc)
    emit("L", name, pc, pi.currentline or -1)
  end
  record.name, current = name, f
  debug.sethook(hook, "c")
  pcall(f, 1, 2, 3)
  debug.sethook()
end
for _, l in ipairs(out) do io.write(l, "\n") end
io.write("READY\n")
io.flush()
io.read("*l")
