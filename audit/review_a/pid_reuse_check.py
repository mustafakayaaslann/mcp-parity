# REVIEW_A repro - covers: Item 9: TS-013 PID-reuse false positive in tests/test_stdio_proxy.py::_get_win32_child_pids
# Expected output (on 9ba7bbb):
#   Windows only. Lists live processes whose recorded parent PID is dead, e.g.
#     dead-parent child 2320 jusched.exe recorded parent 4812
#   processes=N  children whose recorded parent PID is dead=K   (K > 0 means the false positive is possible)
#   Exact PIDs are machine and time dependent.
# Run (from anywhere): <repo>\.venv\Scripts\python.exe audit\review_a\pid_reuse_check.py
#   mcp_parity is imported from <repo>/src relative to this file; no PYTHONPATH needed.
#   Writes no files.
"""TS-013 claim check: does Toolhelp th32ParentProcessID point at PIDs now owned by *younger* processes?"""
import ctypes, ctypes.wintypes as wt
k = ctypes.windll.kernel32
class PE(ctypes.Structure):
    _fields_ = [("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ProcessID", wt.DWORD), ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
                ("th32ModuleID", wt.DWORD), ("cntThreads", wt.DWORD), ("th32ParentProcessID", wt.DWORD), ("pcPriClassBase", wt.LONG),
                ("dwFlags", wt.DWORD), ("szExeFile", ctypes.c_wchar * 260)]
def ctime(pid):
    h = k.OpenProcess(0x1000, False, pid)
    if not h: return None
    c, e, kt, ut = (wt.FILETIME() for _ in range(4))
    ok = k.GetProcessTimes(h, ctypes.byref(c), ctypes.byref(e), ctypes.byref(kt), ctypes.byref(ut)); k.CloseHandle(h)
    return (c.dwHighDateTime << 32 | c.dwLowDateTime) if ok else None
snap = k.CreateToolhelp32Snapshot(2, 0); e = PE(); e.dwSize = ctypes.sizeof(PE); procs = {}
if k.Process32FirstW(snap, ctypes.byref(e)):
    while True:
        procs[e.th32ProcessID] = (e.th32ParentProcessID, e.szExeFile)
        if not k.Process32NextW(snap, ctypes.byref(e)): break
k.CloseHandle(snap)
stale_dead, reused = 0, []
for pid, (ppid, exe) in procs.items():
    if ppid == 0 or pid in (0, 4): continue
    if ppid not in procs:
        stale_dead += 1; print("   dead-parent child", pid, exe, "recorded parent", ppid); continue
    cc, pc = ctime(pid), ctime(ppid)
    if cc and pc and pc > cc:
        reused.append((pid, exe, ppid, procs[ppid][1]))
print(f"processes={len(procs)}  children whose recorded parent PID is dead={stale_dead}")
print(f"children whose recorded parent PID now belongs to a YOUNGER process (PID reuse) = {len(reused)}")
for r in reused[:10]: print("   child", r[0], r[1], "-> recorded parent", r[2], "now", r[3])
