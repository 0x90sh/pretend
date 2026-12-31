// args: a b
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

class Program {
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint GetFileAttributesW(string name);

    delegate int Two(int a, int b);

    static void Try(string name, Action a) {
        try { a(); Console.WriteLine(name + ": nothing"); }
        catch (Exception e) { Console.WriteLine(name + ": " + e.GetType().Name); }
        finally { Console.WriteLine(name + ": after"); }
    }

    static int Main(string[] args) {
        Thread.CurrentThread.CurrentCulture = CultureInfo.InvariantCulture;
        Console.WriteLine("{0} bit, {1}", IntPtr.Size * 8, Environment.Version.Major);
        var d = new Dictionary<string, int> { { "one", 1 }, { "two", 2 }, { "three", 3 } };
        Console.WriteLine(string.Join(",", d.OrderByDescending(x => x.Value).Select(x => x.Key + "=" + x.Value)));
        int zero = args.Length - 2;
        Try("null", () => { object o = zero == 0 ? null : args; o.ToString(); });
        Try("divide", () => Console.WriteLine(5 / zero));
        Try("index", () => Console.WriteLine(args[args.Length]));
        Try("cast", () => Console.WriteLine((string)(object)args));
        Try("file", () => File.ReadAllText("not there.txt"));
        Try("overflow", () => Console.WriteLine(checked(int.MaxValue + args.Length)));

        int sum = 0;
        var all = Enumerable.Range(0, 4).Select(k => new Thread(() => { for (int i = 0; i < 1000; i++) Interlocked.Add(ref sum, i * k); })).ToList();
        all.ForEach(t => t.Start());
        all.ForEach(t => t.Join());
        Console.WriteLine(sum);
        var done = new ManualResetEvent(false);
        ThreadPool.QueueUserWorkItem(x => { sum = (int)x; done.Set(); }, 42);
        Console.WriteLine("{0} {1}", done.WaitOne(10000), sum);

        File.WriteAllText("dotnet.txt", "line 1\r\nline 2 \u00e4\r\n", Encoding.UTF8);
        foreach (var l in File.ReadAllLines("dotnet.txt")) Console.WriteLine(l.Length + " " + l.TrimEnd('\u00e4'));
        Console.WriteLine("{0} {1}", new FileInfo("dotnet.txt").Length, GetFileAttributesW("dotnet.txt") != 0xffffffff);
        File.Delete("dotnet.txt");
        Console.WriteLine("{0} {1}", GetFileAttributesW("dotnet.txt") == 0xffffffff, Marshal.GetLastWin32Error());

        Console.WriteLine(Convert.ToBase64String(Encoding.UTF8.GetBytes("\u00e4bc")));
        using (var h = SHA256.Create()) Console.WriteLine(BitConverter.ToString(h.ComputeHash(Encoding.ASCII.GetBytes("abc"))).Substring(0, 23));
        using (var a = Aes.Create()) {
            a.Key = new byte[16];
            a.IV = new byte[16];
            Console.WriteLine(Convert.ToBase64String(a.CreateEncryptor().TransformFinalBlock(new byte[5], 0, 5)));
        }
        Console.WriteLine(Regex.Replace("a1b22c", "[0-9]+", m => "<" + m.Value + ">"));
        Console.WriteLine("{0:F3} {1:X8} {2:yyyy-MM-dd}", 2.5, 0xbeef, new DateTime(2020, 2, 29));
        Two add = (a, b) => a + b;
        Console.WriteLine(add.Method.Invoke(add.Target, new object[] { 3, 4 }));
        var own = typeof(Program).GetMethods(BindingFlags.NonPublic | BindingFlags.Static);
        Console.WriteLine(Assembly.GetExecutingAssembly().GetName().Name + " " + own.Count(m => m.Name == "Try"));
        GC.Collect();
        GC.WaitForPendingFinalizers();
        Console.Error.WriteLine("last");
        return args.Length + 7;
    }
}
