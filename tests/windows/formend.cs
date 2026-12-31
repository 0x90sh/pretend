// quiet
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;

static class Program {
    delegate bool Each(IntPtr h, IntPtr p);
    [DllImport("user32", CharSet = CharSet.Unicode)] static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool UnregisterClassW(string name, IntPtr module);
    [DllImport("user32")] static extern bool IsWindow(IntPtr h);
    [DllImport("user32")] static extern bool EnumThreadWindows(int id, Each each, IntPtr p);
    [DllImport("kernel32")] static extern int GetCurrentThreadId();
    [DllImport("kernel32", CharSet = CharSet.Unicode)] static extern IntPtr GetModuleHandleW(string name);
    static List<IntPtr> windows = new List<IntPtr>();
    static List<string> names = new List<string>();
    static string Class(IntPtr h) { var s = new StringBuilder(200); GetClassNameW(h, s, 200); return s.ToString(); }
    static string Short(string s) { int i = s.IndexOf(".app."); return i < 0 ? s : s.Substring(0, i); }
    [STAThread]
    static void Main() {
        int main = GetCurrentThreadId();
        var f = new Form { StartPosition = FormStartPosition.Manual, Location = new Point(-5000, -5000), ShowInTaskbar = false, Text = "x" };
        f.Controls.Add(new TextBox());
        var t = new System.Windows.Forms.Timer { Interval = 50 };
        t.Tick += (s, e) => {
            t.Stop();
            EnumThreadWindows(main, (h, p) => { if (Class(h).StartsWith("WindowsForms10")) { windows.Add(h); names.Add(Class(h)); } return true; }, IntPtr.Zero);
            f.Close();
        };
        t.Start();
        AppDomain.CurrentDomain.ProcessExit += (s, e) => {
            Console.WriteLine("same thread " + (GetCurrentThreadId() == main));
            for (int i = 0; i < windows.Count; i++) Console.WriteLine(i + " " + Short(names[i]) + " window " + IsWindow(windows[i]));
            foreach (var n in new HashSet<string>(names)) { bool ok = UnregisterClassW(n, GetModuleHandleW(null)); Console.WriteLine(Short(n) + " " + ok + " " + (ok ? 0 : Marshal.GetLastWin32Error())); }
        };
        Application.Run(f);
        Console.WriteLine("closed");
    }
}
