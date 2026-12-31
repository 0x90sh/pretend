using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

namespace Shop;

public interface IPriced { decimal Price { get; } static abstract IPriced Free(); }
public record Item(string Name, decimal Price, params string[] Tags) : IPriced {
    public static IPriced Free() => new Item("nothing", 0);
    public string this[int i] => Tags[i];
}
public readonly struct Money<T>(T amount) where T : struct {
    public T Amount { get; } = amount;
    public static implicit operator Money<T>(T v) => new(v);
    public override string ToString() => $"{Amount:0.00}";
}

public static class Program {
    static async IAsyncEnumerable<int> Count(int n) {
        for (var i = 0; i < n; i++) { await Task.Yield(); yield return i; }
    }
    static string Say(object? o) => o switch {
        null => "nothing",
        int and > 5 => "much",
        Item { Tags: [var first, ..] } => first,
        IEnumerable<int> l when l.Any() => string.Join(',', l),
        _ => o.GetType().Name,
    };
    public static async Task<int> Main(string[] args) {
        var items = new List<Item> { new("bolt", 2.5m, "metal", "small"), new("nut", 1), new("saw", 20m, "tool") };
        var q = from i in items where i.Price > 1 orderby i.Price descending select new { i.Name, Total = i.Price * 2 };
        foreach (var (x, n) in q.Select((x, n) => (x, n))) Console.WriteLine($"{n}: {x.Name,-6}{x.Total,8:0.00}");
        await foreach (var i in Count(3)) Console.Write(Say(i * 3) + " ");
        Span<int> s = stackalloc int[4]; s.Fill(7); s[^1] = 1;
        Money<decimal> m = 3.5m; int Local(int k) => k <= 1 ? 1 : k * Local(k - 1);
        Console.WriteLine($"{Say(items[0])} {Say(new[] { 1, 2 })} {m} {Local(6)} {s[1..].Length} {"""a "raw" text"""}");
        try { checked { var b = int.MaxValue; b += args.Length + 1; } } catch (OverflowException e) when (e.Message.Length > 0) { Console.WriteLine("over"); }
        return items.GroupBy(i => i.Tags.Length).ToDictionary(g => g.Key, g => g.Count())[0];
    }
}
