// args: KEY
using System;
using System.IO;
using System.Reflection;
using System.Reflection.Emit;
using System.Runtime.InteropServices;

namespace Shop {
    static class Start {
        [DllImport("kernel32")]
        static extern int MulDiv(int a, int b, int c);

        static byte[] Unlock(byte[] data, byte key) {
            var v = new byte[data.Length];
            for (int i = 0; i < v.Length; i++) v[i] = (byte)(data[i] ^ key ^ i);
            return v;
        }
        static Func<int, int> Make() {
            var m = new DynamicMethod("twice", typeof(int), new[] { typeof(int) });
            var g = m.GetILGenerator();
            g.Emit(OpCodes.Ldarg_0);
            g.Emit(OpCodes.Ldc_I4, 1234);
            g.Emit(OpCodes.Xor);
            g.Emit(OpCodes.Ret);
            return (Func<int, int>)m.CreateDelegate(typeof(Func<int, int>));
        }
        static long Mix(string name, int count, double rate, bool loud, long big, char sign) {
            long v = big + count;
            foreach (char c in name) v = v * 31 + c;
            return loud ? v + sign + (long)rate : v;
        }
        static int Main(string[] args) {
            var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("part");
            var b = new byte[s.Length];
            s.Read(b, 0, b.Length);
            var part = Assembly.Load(Unlock(b, 0x5a));
            var check = part.GetType("Part.Lock").GetMethod("Check");
            bool good = (bool)check.Invoke(null, new object[] { args.Length > 0 ? args[0] : "" });
            Console.WriteLine(good ? "open" : "closed");
            Console.WriteLine(Make()(MulDiv(6, 7, 2)));
            Console.WriteLine(Mix("lamp", -3, 2.5, true, 1L << 40, '%'));
            try { Never(null); } catch (ArgumentNullException e) { Console.WriteLine(e.ParamName); }
            return good ? 0 : 3;
        }
        static void Never(string x) {
            if (x == null) throw new ArgumentNullException("x");
            Console.WriteLine(x.Length);
        }
        static int Unused(int a) { return a * 77; }
    }
}
