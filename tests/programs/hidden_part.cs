namespace Part {
    public static class Lock {
        static readonly byte[] want = { 0x35, 0x2f, 0x39, 0x2e, 0x68 };
        public static bool Check(string key) {
            if (key.Length != want.Length) return false;
            for (int i = 0; i < want.Length; i++)
                if (Turn(key[i], i) != want[i]) return false;
            return true;
        }
        static int Turn(char c, int i) { return c ^ 0x5a; }
    }
}
