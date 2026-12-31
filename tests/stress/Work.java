// A long day in Java. It prints the same everywhere.
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import java.util.function.*;
import java.util.regex.*;
import java.util.stream.*;
import java.util.zip.*;

public class Work {
    sealed interface Shape permits Round, Box {}
    record Round(double r) implements Shape {}
    record Box(double a, double b) implements Shape {}

    static double area(Shape s) {
        return switch (s) {
            case Round c -> Math.PI * c.r() * c.r();
            case Box b when b.a() == b.b() -> -b.a();
            case Box b -> b.a() * b.b();
        };
    }
    static int fib(int n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }
    static int deep(int n) { return deep(n + 1) + 1; }

    public static void main(String[] a) throws Exception {
        System.out.println(fib(27) + " " + area(new Round(2)) + " " + area(new Box(2, 3)) + " " + area(new Box(2, 2)));
        int[] v = new Random(7).ints(100000, 0, 1000000).toArray();
        int[] p = v.clone();
        Arrays.sort(v);
        Arrays.parallelSort(p);
        System.out.println(v[500] + " " + Arrays.equals(v, p) + " " + Arrays.stream(v).asLongStream().sum());
        TreeMap<String, Long> words = Stream.of("the cat and the dog and the end".split(" ")).collect(Collectors.groupingBy(Function.identity(), TreeMap::new, Collectors.counting()));
        System.out.println(words);
        try (var e = Executors.newFixedThreadPool(4)) {
            var f = new ArrayList<Future<Integer>>();
            for (int i = 0; i < 20; i++) { int n = i; f.add(e.submit(() -> { if (n == 13) throw new IllegalStateException("job " + n); return n * n; })); }
            int s = 0;
            for (var x : f) try { s += x.get(); } catch (ExecutionException x2) { System.out.println(x2.getCause().getMessage()); }
            System.out.println(s);
        }
        var hits = new AtomicInteger();
        try (var e = Executors.newVirtualThreadPerTaskExecutor()) { for (int i = 0; i < 200; i++) e.submit(() -> { Thread.sleep(3); return hits.incrementAndGet(); }); }
        System.out.println(hits);
        Path d = Files.createTempDirectory("work");
        Path z = d.resolve("a.zip");
        try (var o = new ZipOutputStream(Files.newOutputStream(z))) { o.putNextEntry(new ZipEntry("in/ä.txt")); o.write("zeile\n".repeat(3000).getBytes()); o.closeEntry(); }
        try (var i = new ZipFile(z.toFile())) { var e = i.entries().nextElement(); System.out.println(e.getSize() + " " + new String(i.getInputStream(e).readNBytes(5)) + " " + e.getCrc()); }
        Files.writeString(d.resolve("t"), "one\ntwo\n", StandardCharsets.UTF_8);
        try (var l = Files.lines(d.resolve("t"))) { System.out.println(l.map(String::toUpperCase).toList()); }
        try (var w = Files.walk(d)) { w.sorted(Comparator.reverseOrder()).forEach(x -> x.toFile().delete()); }
        System.out.println(Files.exists(d));
        System.out.println(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest("x".repeat(9999).getBytes())).substring(0, 20));
        var g = KeyPairGenerator.getInstance("EC"); g.initialize(256); var k = g.generateKeyPair();
        var sg = Signature.getInstance("SHA256withECDSA"); sg.initSign(k.getPrivate()); sg.update(new byte[9]); byte[] sig = sg.sign(); sg.initVerify(k.getPublic()); sg.update(new byte[9]); System.out.println(sg.verify(sig));
        try (var s = new ServerSocket(0, 5, InetAddress.getLoopbackAddress())) {
            var t = new Thread(() -> { try (var c = s.accept()) { c.getOutputStream().write(new StringBuilder(new String(c.getInputStream().readNBytes(5))).reverse().toString().getBytes()); } catch (Exception e) { System.out.println(e); } });
            t.start();
            try (var c = new Socket(s.getInetAddress(), s.getLocalPort())) { c.getOutputStream().write("hello".getBytes()); System.out.println(new String(c.getInputStream().readAllBytes())); }
            t.join();
        }
        var m = Pattern.compile("(?<l>[a-z])(\\d+)").matcher("a1 b22"); while (m.find()) System.out.print(m.group("l") + m.group(2).length() + " ");
        System.out.println(LocalDate.of(2026, 2, 28).plusDays(1).getDayOfWeek() + " " + ZonedDateTime.of(2026, 7, 1, 12, 0, 0, 0, ZoneId.of("Europe/Zurich")).toInstant() + " " + Duration.ofMinutes(90));
        System.out.println(new java.math.BigInteger("3").pow(300).mod(new java.math.BigInteger("1000007")) + " " + new java.math.BigDecimal("1").divide(new java.math.BigDecimal("7"), 20, java.math.RoundingMode.HALF_UP) + String.format(" %08.3f %x %,d", 3.14159, 255, 1234567));
        try { deep(0); } catch (StackOverflowError e) { System.out.println("deep"); }
        try { Object o = "x"; Integer i = (Integer) o; } catch (ClassCastException e) { System.out.println("cast"); }
        try { int[] q = new int[2]; q[a.length + 2] = 1; } catch (ArrayIndexOutOfBoundsException e) { System.out.println(e.getMessage()); }
        try { String s = a.length > 5 ? "" : null; s.length(); } catch (NullPointerException e) { System.out.println("null"); }
        var keep = new ArrayList<byte[]>(); for (int i = 0; i < 4000; i++) { var b = new byte[50000]; if (i % 400 == 0) keep.add(b); } System.gc(); System.out.println(keep.size());
        var pb = new ProcessBuilder("/bin/sh", "-c", "read x; echo got $x; exit 3").redirectErrorStream(true).start(); pb.getOutputStream().write("it\n".getBytes()); pb.getOutputStream().close(); System.out.print(new String(pb.getInputStream().readAllBytes())); System.out.println(pb.waitFor());
        Runtime.getRuntime().addShutdownHook(new Thread(() -> System.out.println("bye")));
        System.exit(14);
    }
}
