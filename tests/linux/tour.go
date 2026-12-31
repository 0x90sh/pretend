//go:build linux

// What Go programs need: threads, signals, files, processes, sockets, numbers. Every line has to be
// the same on every processor.
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"math/big"
	"math/bits"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

func check(e error) {
	if e != nil {
		fmt.Println("error", e)
	}
}

func files() {
	check(os.MkdirAll("a/b", 0o755))
	check(os.WriteFile("a/b/f", bytes.Repeat([]byte("line\n"), 1000), 0o640))
	s, e := os.Stat("a/b/f")
	check(e)
	fmt.Println(s.Name(), s.Size(), s.Mode(), s.IsDir())
	check(os.Symlink("b/f", "a/l"))
	fmt.Println(os.Readlink("a/l"))
	l, _ := os.Lstat("a/l")
	fmt.Println(l.Mode(), l.Size())
	f, e := os.OpenFile("a/b/f", os.O_RDWR|os.O_APPEND, 0)
	check(e)
	f.WriteString("end\n")
	b := make([]byte, 8)
	fmt.Println(f.ReadAt(b, 4996))
	fmt.Printf("%q\n", b)
	check(f.Truncate(10))
	fmt.Println(f.Seek(0, io.SeekEnd))
	f.Close()
	check(os.Chmod("a/b/f", 0o600))
	when := time.Unix(1234567890, 5000)
	check(os.Chtimes("a/b/f", when, when))
	s, _ = os.Stat("a/b/f")
	fmt.Println(s.Mode(), s.ModTime().UnixNano())
	filepath.Walk("a", func(p string, i os.FileInfo, e error) error { fmt.Println(p, i.IsDir()); return e })
	_, e = os.Open("nothing")
	fmt.Println(e, errors.Is(e, os.ErrNotExist))
	fmt.Println(os.Remove("a"))
	check(os.RemoveAll("a"))
	var fl syscall.Flock_t
	g, _ := os.Create("lock")
	fl.Type, fl.Start, fl.Len = syscall.F_WRLCK, 5, 10
	check(syscall.FcntlFlock(g.Fd(), syscall.F_SETLK, &fl))
	fmt.Println(syscall.Flock(int(g.Fd()), syscall.LOCK_EX|syscall.LOCK_NB))
	n, _, no := syscall.Syscall(syscall.SYS_FCNTL, g.Fd(), syscall.F_GETFL, 0)
	fmt.Println(n&3, no)
}

func threads() {
	var wg sync.WaitGroup
	var sum atomic.Int64
	var mu sync.Mutex
	all := map[int]int{}
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if i%7 == 0 {
				runtime.LockOSThread()
			}
			for k := 0; k < 200; k++ {
				sum.Add(int64(i * k))
				if k%50 == 0 {
					runtime.Gosched()
				}
			}
			mu.Lock()
			all[i%5]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	fmt.Println(sum.Load(), all)
	c, done := make(chan int, 3), make(chan bool)
	go func() {
		t := 0
		for v := range c {
			t += v
		}
		fmt.Println("from the channel", t)
		close(done)
	}()
	for i := range 1000 {
		c <- i
	}
	close(c)
	<-done
	select {
	case <-time.After(20 * time.Millisecond):
		fmt.Println("time is up")
	case <-make(chan int):
	}
	var stop atomic.Bool
	go func() {
		time.Sleep(5 * time.Millisecond)
		stop.Store(true)
	}()
	for !stop.Load() {
	}
	runtime.GC()
	debug.FreeOSMemory()
	fmt.Println("collected")
}

func signals() {
	c := make(chan os.Signal, 4)
	signal.Notify(c, syscall.SIGUSR1, syscall.SIGHUP)
	syscall.Kill(os.Getpid(), syscall.SIGUSR1)
	fmt.Println(<-c)
	syscall.Kill(os.Getpid(), syscall.SIGHUP)
	fmt.Println(<-c)
	func() {
		defer func() { fmt.Println("caught:", recover()) }()
		var p *[4]int
		fmt.Println(p[2])
	}()
	func() {
		defer func() { fmt.Println("caught:", recover()) }()
		z := 0
		fmt.Println(5 / z)
	}()
	func() {
		defer func() { fmt.Println("caught:", recover()) }()
		a, i := []int{1, 2}, 5
		fmt.Println(a[i])
	}()
}

func deep(n int) int {
	var room [200]byte
	room[n%200] = byte(n)
	if n == 0 {
		return 0
	}
	return deep(n-1) + int(room[n%200])
}

func numbers() {
	fmt.Printf("%v %.12f %.12f %.12f %.12f %.12f\n", math.Sqrt(2), math.Sin(1), math.Exp(1.5), math.Pow(2, 0.5), math.Log(10), math.Atan2(1, 2))
	fmt.Println(math.Floor(-1.5), math.Ceil(-1.5), math.Trunc(-1.5), math.Round(2.5), math.RoundToEven(2.5))
	fmt.Println(float32(1)/3, 1.0/3, math.MaxFloat64, math.SmallestNonzeroFloat64, math.Inf(1), math.FMA(1e16, 1, 1))
	x := uint64(0x123456789abcdef0)
	fmt.Println(bits.LeadingZeros64(x), bits.TrailingZeros64(x), bits.OnesCount64(x), bits.Reverse64(x), bits.ReverseBytes64(x), bits.RotateLeft64(x, 13))
	hi, lo := bits.Mul64(x, x)
	q, r := bits.Div64(5, x, 7)
	fmt.Println(hi, lo, q, r)
	var i8, big64 = int8(-128), int64(math.MinInt64)
	var minus = -1
	fmt.Println(i8/int8(minus), big64/int64(minus), big64%int64(minus), -7/2, -7%2, x>>70)
	f := 3.99
	fmt.Println(int(f), int(-f), uint8(int(f)), int32(-f), int64(float32(16777217)))
	a := new(big.Int).Exp(big.NewInt(3), big.NewInt(500), nil)
	b := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 521), big.NewInt(1))
	fmt.Println(new(big.Int).Mod(a, big.NewInt(1000000007)), b.ProbablyPrime(3), new(big.Int).ModInverse(a, b).BitLen())
	fmt.Println(deep(20000))
	c := complex(1, 2)
	fmt.Println(c*c, c/complex(3, -1))
}

func hashes() {
	d := bytes.Repeat([]byte("Pretends "), 1000)
	fmt.Printf("%x\n%x\n%x\n%x\n%08x\n", md5.Sum(d), sha1.Sum(d), sha256.Sum256(d), sha512.Sum512(d), crc32.ChecksumIEEE(d))
	fmt.Printf("%08x\n", crc32.Checksum(d, crc32.MakeTable(crc32.Castagnoli)))
	k, _ := aes.NewCipher([]byte("0123456789abcdef"))
	g, _ := cipher.NewGCM(k)
	s := g.Seal(nil, make([]byte, 12), d[:100], []byte("more"))
	fmt.Println(hex.EncodeToString(s))
	o, e := g.Open(nil, make([]byte, 12), s, []byte("more"))
	fmt.Println(string(o[:18]), e)
	key := ed25519.NewKeyFromSeed(d[:32])
	sig := ed25519.Sign(key, d)
	fmt.Println(hex.EncodeToString(sig), ed25519.Verify(key.Public().(ed25519.PublicKey), d, sig))
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	w.Write(d)
	w.Close()
	u, _ := gzip.NewReader(&z)
	all, _ := io.ReadAll(u)
	fmt.Println(len(all), bytes.Equal(all, d), binary.BigEndian.Uint32(d), binary.LittleEndian.Uint64(d))
}

func processes() {
	if len(os.Args) > 1 {
		return
	}
	c := exec.Command(os.Args[0], "child", "two words")
	c.Env = append(os.Environ(), "MORE=yes")
	c.Stdin = strings.NewReader("one\ntwo\n")
	out, e := c.CombinedOutput()
	fmt.Printf("%s%v\n", out, e)
	fmt.Println(exec.Command("/nothing/here").Run())
	c = exec.Command(os.Args[0], "sleep")
	check(c.Start())
	time.Sleep(10 * time.Millisecond)
	c.Process.Signal(syscall.SIGTERM)
	fmt.Println(c.Wait())
	out, e = exec.Command("/bin/sh", "-c", "echo from the shell; exit 4").Output()
	fmt.Printf("%s%v\n", out, e)
	r, w, _ := os.Pipe()
	go func() { fmt.Fprintln(w, "through a pipe"); w.Close() }()
	b, _ := io.ReadAll(r)
	fmt.Print(string(b))
}

func network() {
	l, e := net.Listen("tcp", "127.0.0.1:0")
	check(e)
	go func() {
		c, _ := l.Accept()
		s := bufio.NewScanner(c)
		for s.Scan() {
			fmt.Fprintf(c, "you said %s\n", s.Text())
		}
		c.Close()
	}()
	c, e := net.Dial("tcp", l.Addr().String())
	check(e)
	fmt.Fprint(c, "hello\nbye\n")
	c.(*net.TCPConn).CloseWrite()
	b, _ := io.ReadAll(c)
	fmt.Print(string(b))
	m := http.NewServeMux()
	m.HandleFunc("/x", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, "%s %s", r.Method, r.URL.Query().Get("q")) })
	h, _ := net.Listen("tcp", "127.0.0.1:0")
	go http.Serve(h, m)
	r, e := http.Get("http://" + h.Addr().String() + "/x?q=5")
	check(e)
	b, _ = io.ReadAll(r.Body)
	fmt.Println(r.StatusCode, string(b))
	u, e := net.ListenPacket("udp", "127.0.0.1:0")
	check(e)
	v, _ := net.Dial("udp", u.LocalAddr().String())
	v.Write([]byte("a packet"))
	p := make([]byte, 100)
	n, _, e := u.ReadFrom(p)
	fmt.Println(string(p[:n]), e)
	x, e := net.Listen("unix", "sock")
	check(e)
	go func() { y, _ := net.Dial("unix", "sock"); y.Write([]byte("near")); y.Close() }()
	y, _ := x.Accept()
	b, _ = io.ReadAll(y)
	fmt.Println(string(b))
	x.Close()
	c, _ = net.Dial("tcp", h.Addr().String())
	c.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	_, e = c.Read(p)
	fmt.Println(e.(net.Error).Timeout())
}

type item struct {
	Name string            `json:"name"`
	N    []float64         `json:"n"`
	M    map[string]any    `json:"m,omitempty"`
	T    map[string]string `json:"-"`
}

func texts() {
	i := item{Name: "é<x>", N: []float64{1, 2.5, 1e30}, M: map[string]any{"z": 1, "a": []int{3}}}
	b, _ := json.Marshal(i)
	fmt.Println(string(b))
	var k item
	fmt.Println(json.Unmarshal(b, &k), k)
	re := regexp.MustCompile(`(\w+)@(\w+)\.com`)
	fmt.Println(re.FindAllStringSubmatch("a@b.com, cc@dd.com", -1), re.ReplaceAllString("x@y.com", "$2 $1"))
	w := strings.Fields("the quick brown fox jumps over the lazy dog")
	sort.Strings(w)
	fmt.Println(w, strings.ToUpper("straße"), strings.Title("two words"))
	fmt.Printf("%08.3f|%-6s|%+d|%x|%q|%v|%T\n", 3.14159, "ab", 5, "hi", 'x', []any{nil, true}, i)
	t := time.Date(2024, 2, 29, 12, 30, 0, 0, time.UTC)
	fmt.Println(t.Format(time.RFC1123), t.AddDate(1, 0, 0).Weekday(), t.Unix(), t.YearDay())
}

func main() {
	if len(os.Args) > 1 {
		if os.Args[1] == "sleep" {
			time.Sleep(time.Minute)
		}
		b, _ := io.ReadAll(os.Stdin)
		fmt.Printf("child %q %s %q\n", os.Args[1:], os.Getenv("MORE"), b)
		os.Exit(3)
	}
	for _, f := range []func(){files, threads, signals, numbers, hashes, processes, network, texts} {
		f()
		fmt.Println("--")
	}
	defer fmt.Println("not shown")
	os.Exit(7)
}
