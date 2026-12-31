// Catches exceptions without a word, for `run` and `trace exceptions`, and passes objects around.
using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;

namespace Depot
{
    public class Part
    {
        public string Name;
    }

    public sealed class Item : Part
    {
        public int Count { get; set; }
        public decimal Price;
        public DateTime When;
        public List<string> Tags = new List<string>();
        public Item Next;
    }

    public sealed class Store
    {
        public int Total;
        readonly List<Item> items = new List<Item>();

        [MethodImpl(MethodImplOptions.NoInlining)]
        static byte Narrow(int n) { return checked((byte)n); }

        [MethodImpl(MethodImplOptions.NoInlining)]
        public void Add(Item item, int limit)
        {
            try
            {
                items.Add(item);
                Total += Narrow(item.Count);
            }
            catch (OverflowException) { }
        }
    }

    static class Program
    {
        static void Main()
        {
            try { int.Parse("seven"); } catch (FormatException) { }
            var s = new Store();
            var i = new Item { Name = "bolt", Count = 7, Price = 1.25m, When = new DateTime(2024, 2, 3, 4, 5, 6) };
            i.Tags.Add("m8");
            i.Tags.Add("steel");
            s.Add(i, 9);
            foreach (int n in new[] { 300, 4000 })
                s.Add(new Item { Name = "nut", Count = n }, 9);
            Console.WriteLine("total " + s.Total);
        }
    }
}
