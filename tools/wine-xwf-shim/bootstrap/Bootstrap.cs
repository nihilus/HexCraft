// HexCraft.ShimBootstrap — embedded in the shim as ShimBootstrap.dll
// (bytes in src/clr.rs). Regenerate after editing this file:
//
//   sh bootstrap/regen.sh
//
// which compiles this source with the .NET Framework csc (under Wine
// on Linux, see the script) and re-embeds the result into
// src/clr.rs. Do not edit the byte array by hand.
//
// FixApplicationName(string) return codes:
//   0  ApplicationName set (or already set) AND plugin delegates registered
//   2  ApplicationName set, but delegate registration failed
//   3  ApplicationName could not be set
//   4  unexpected exception
// Invoke(string) return codes: the plugin entry's own return value,
// -1000 when the entry threw a managed exception (caught here and
// forwarded via XWF_OutputMessage), -1001 when no delegate is
// registered for the named entry.
using System;
using System.Reflection;
using System.Runtime.InteropServices;
namespace HexCraft.ShimBootstrap {
    public static class Bootstrap {
        delegate int InitFn(uint version, uint flags, IntPtr hwnd, IntPtr reserved);
        delegate int PrepareFn(IntPtr volume, IntPtr evidence, uint opType, IntPtr reserved);
        delegate int ProcessFn(int item, IntPtr reserved);
        delegate int ProcessExFn(int item, IntPtr handle, IntPtr reserved);
        [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
        delegate void OutputFn(string message, uint flags);
        static InitFn initFn; static PrepareFn prepareFn; static PrepareFn finalizeFn;
        static ProcessFn processFn; static ProcessExFn processExFn; static OutputFn outputFn;
        static bool registered;
        [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr LoadLibraryW(string path);
        [DllImport("kernel32", CharSet = CharSet.Ansi)]
        static extern IntPtr GetProcAddress(IntPtr module, string name);
        [DllImport("kernel32")]
        static extern IntPtr GetModuleHandle(IntPtr name);
        static void Forward(string text) {
            try {
                if (outputFn == null) {
                    IntPtr host = GetModuleHandle(IntPtr.Zero);
                    IntPtr addr = host == IntPtr.Zero ? IntPtr.Zero : GetProcAddress(host, "XWF_OutputMessage");
                    if (addr != IntPtr.Zero) outputFn = (OutputFn)Marshal.GetDelegateForFunctionPointer(addr, typeof(OutputFn));
                }
                if (outputFn != null) outputFn(text, 0);
            } catch {}
        }
        // True only when the plugin module loaded and its mandatory
        // XT_Init delegate was created; the other entries are optional
        // exactly as in the X-Tensions API.
        static bool Register(string pluginPath) {
            if (registered) return initFn != null;
            if (String.IsNullOrEmpty(pluginPath)) return false;
            try {
                IntPtr mod = LoadLibraryW(pluginPath);
                if (mod == IntPtr.Zero) return false;
                IntPtr aInit = GetProcAddress(mod, "XT_Init");
                if (aInit != IntPtr.Zero) initFn = (InitFn)Marshal.GetDelegateForFunctionPointer(aInit, typeof(InitFn));
                IntPtr aPrep = GetProcAddress(mod, "XT_Prepare");
                if (aPrep != IntPtr.Zero) prepareFn = (PrepareFn)Marshal.GetDelegateForFunctionPointer(aPrep, typeof(PrepareFn));
                IntPtr aProc = GetProcAddress(mod, "XT_ProcessItem");
                if (aProc != IntPtr.Zero) processFn = (ProcessFn)Marshal.GetDelegateForFunctionPointer(aProc, typeof(ProcessFn));
                IntPtr aProcEx = GetProcAddress(mod, "XT_ProcessItemEx");
                if (aProcEx != IntPtr.Zero) processExFn = (ProcessExFn)Marshal.GetDelegateForFunctionPointer(aProcEx, typeof(ProcessExFn));
                IntPtr aFin = GetProcAddress(mod, "XT_Finalize");
                if (aFin != IntPtr.Zero) finalizeFn = (PrepareFn)Marshal.GetDelegateForFunctionPointer(aFin, typeof(PrepareFn));
                registered = initFn != null;
                return registered;
            } catch { return false; }
        }
        static long Parse(string s) { return long.Parse(s); }
        public static int Invoke(string argument) {
            string[] parts = (argument ?? "").Split('|');
            string entry = parts.Length > 0 ? parts[0] : "";
            long a1 = parts.Length > 1 ? Parse(parts[1]) : 0;
            long a2 = parts.Length > 2 ? Parse(parts[2]) : 0;
            long a3 = parts.Length > 3 ? Parse(parts[3]) : 0;
            long a4 = parts.Length > 4 ? Parse(parts[4]) : 0;
            try {
                switch (entry) {
                    case "XT_Init": if (initFn == null) return -1001; return initFn((uint)a1, (uint)a2, (IntPtr)a3, (IntPtr)a4);
                    case "XT_Prepare": if (prepareFn == null) return -1001; return prepareFn((IntPtr)a1, (IntPtr)a2, (uint)a3, (IntPtr)a4);
                    case "XT_Finalize": if (finalizeFn == null) return -1001; return finalizeFn((IntPtr)a1, (IntPtr)a2, (uint)a3, (IntPtr)a4);
                    case "XT_ProcessItem": if (processFn == null) return -1001; return processFn((int)a1, (IntPtr)a2);
                    // a2 is the host-opened item handle, a3 the reserved pointer.
                    case "XT_ProcessItemEx": if (processExFn == null) return -1001; return processExFn((int)a1, (IntPtr)a2, (IntPtr)a3);
                    default: return -1001;
                }
            } catch (Exception e) {
                Forward(entry + " threw " + e.GetType().FullName + ": " + e.Message);
                return -1000;
            }
        }
        public static int FixApplicationName(string argument) {
            string desired = argument ?? "wine-xwf-shim.exe";
            string pluginPath = null;
            int bar = desired.IndexOf('|');
            if (bar >= 0) { pluginPath = desired.Substring(bar + 1); desired = desired.Substring(0, bar); }
            bool nameFixed;
            try {
                bool registeredOk = Register(pluginPath);
                AppDomain ad = AppDomain.CurrentDomain;
                string before = ad.SetupInformation.ApplicationName;
                if (!String.IsNullOrEmpty(before)) { nameFixed = true; }
                else {
                    Type t = typeof(AppDomain);
                    PropertyInfo prop = t.GetProperty("SetupInformationNoCopy", BindingFlags.NonPublic | BindingFlags.Instance);
                    object real = prop != null ? prop.GetValue(ad, null) : null;
                    if (real == null) {
                        foreach (string fname in new string[]{"_setup","m_setup","setup","m_setupInfo","_setupInfo"}) {
                            FieldInfo f = t.GetField(fname, BindingFlags.NonPublic | BindingFlags.Instance);
                            if (f != null) { real = f.GetValue(ad); break; }
                        }
                    }
                    if (real != null) { ((AppDomainSetup)real).ApplicationName = desired; }
                    nameFixed = !String.IsNullOrEmpty(ad.SetupInformation.ApplicationName);
                }
                if (!nameFixed) return 3;
                return registeredOk ? 0 : 2;
            } catch (Exception) { return 4; }
        }
    }
}
