package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"text/template"
	"time"
	"unicode/utf8"
)

type Item struct {
	Name string            `json:"name"`
	Tags []string          `json:"tags,omitempty"`
	More map[string]any    `json:"more"`
	In   *Item             `json:"in,omitempty"`
}

type notFound struct{ id int }

func (e *notFound) Error() string { return fmt.Sprint("no item ", e.id) }

func check(err error) {
	if err != nil {
		fmt.Println("error:", err)
		os.Exit(1)
	}
}

func primes(n int) int {
	ch := make(chan int)
	go func() {
		for i := 2; ; i++ {
			ch <- i
		}
	}()
	p := 0
	for i := 0; i < n; i++ {
		p = <-ch
		next := make(chan int)
		go func(in, out chan int, p int) {
			for {
				if v := <-in; v%p != 0 {
					out <- v
				}
			}
		}(ch, next, p)
		ch = next
	}
	return p
}

func sum[T int | float64](v ...T) (s T) {
	for _, x := range v {
		s += x
	}
	return
}

func main() {
	if len(os.Args) > 1 {
		in, _ := io.ReadAll(os.Stdin)
		fmt.Print(strings.ToUpper(string(in)), os.Getenv("WORD"))
		os.Exit(3)
	}
	fmt.Println(primes(150), sum(1, 2, 3), sum(0.5, 0.25))

	var n atomic.Int64
	var wg sync.WaitGroup
	var mu sync.Mutex
	seen := map[int]int{}
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				n.Add(1)
				mu.Lock()
				seen[j%10]++
				mu.Unlock()
				if j%25 == 0 {
					runtime.Gosched()
				}
			}
		}()
	}
	wg.Wait()
	fmt.Println(n.Load(), seen)
	ctx, stop := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer stop()
	select {
	case <-ctx.Done():
		fmt.Println(ctx.Err())
	case <-time.After(5 * time.Second):
		fmt.Println("too late")
	}

	h := func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Way", r.Proto)
		fmt.Fprintf(w, "%s %s %d", r.Method, r.URL.Query().Get("q"), len(b))
	}
	for _, s := range []*httptest.Server{httptest.NewServer(http.HandlerFunc(h)), httptest.NewTLSServer(http.HandlerFunc(h))} {
		r, err := s.Client().Post(s.URL+"/a?q=x+y", "text/plain", strings.NewReader(strings.Repeat("z", 70000)))
		check(err)
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		fmt.Println(r.StatusCode, r.Header.Get("X-Way"), string(b), r.TLS != nil)
		s.Close()
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	check(err)
	go func() {
		c, _ := l.Accept()
		s := bufio.NewScanner(c)
		for s.Scan() {
			fmt.Fprintln(c, len(s.Text()))
		}
		c.Close()
	}()
	c, err := net.Dial("tcp", l.Addr().String())
	check(err)
	fmt.Fprint(c, "four\nseven77\n")
	c.(*net.TCPConn).CloseWrite()
	b, _ := io.ReadAll(c)
	fmt.Printf("%q\n", b)

	it := Item{"é", []string{"a"}, map[string]any{"z": 1.5, "b": []int{1}, "a": nil}, &Item{Name: "<in>"}}
	j, err := json.Marshal(it)
	check(err)
	fmt.Println(string(j))
	var back Item
	check(json.Unmarshal(j, &back))
	fmt.Println(back.In.Name, reflect.TypeOf(back).Field(1).Tag.Get("json"), reflect.DeepEqual(back.Tags, it.Tags))
	fmt.Println(json.Unmarshal([]byte(`{"name":5}`), &back))
	var buf bytes.Buffer
	check(gob.NewEncoder(&buf).Encode([]string{"x", "y"}))
	var g []string
	check(gob.NewDecoder(&buf).Decode(&g))
	fmt.Println(g, buf.Len())

	d, err := os.MkdirTemp("", "work")
	check(err)
	defer os.RemoveAll(d)
	f, err := os.Create(filepath.Join(d, "a.zip"))
	check(err)
	z := zip.NewWriter(f)
	for i := 0; i < 3; i++ {
		w, _ := z.Create(fmt.Sprintf("in/%d.txt", i))
		fmt.Fprint(w, strings.Repeat("line\n", 1000*i))
	}
	check(z.Close())
	check(f.Close())
	r, err := zip.OpenReader(f.Name())
	check(err)
	for _, e := range r.File {
		fmt.Print(e.Name, " ", e.UncompressedSize64, " ", e.CRC32, "; ")
	}
	r.Close()
	fmt.Println()
	filepath.WalkDir(d, func(p string, e os.DirEntry, _ error) error {
		fmt.Print(strings.HasSuffix(p, ".zip"), " ")
		return nil
	})
	_, err = os.Open(filepath.Join(d, "none"))
	fmt.Println(errors.Is(err, os.ErrNotExist))

	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	for i := 0; i < 5000; i++ {
		fmt.Fprintf(w, "%d,", i*i%1000)
	}
	w.Close()
	u, _ := gzip.NewReader(&gz)
	raw, _ := io.ReadAll(u)
	fmt.Println(len(raw), hex.EncodeToString(sha256.New().Sum(raw[:4])[:8]), hex.EncodeToString(func() []byte { s := sha256.Sum256(raw); return s[:6] }()))
	k, _ := aes.NewCipher(make([]byte, 32))
	a, _ := cipher.NewGCM(k)
	fmt.Println(hex.EncodeToString(a.Seal(nil, make([]byte, 12), []byte("secret"), nil)))
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	sig := ed25519.Sign(key, []byte("m"))
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	check(err)
	fmt.Println(hex.EncodeToString(sig[:8]), ed25519.Verify(key.Public().(ed25519.PublicKey), []byte("m"), sig), len(der))

	x := new(big.Int).Exp(big.NewInt(3), big.NewInt(1000), nil)
	fmt.Println(x.BitLen(), new(big.Int).ModInverse(big.NewInt(3), big.NewInt(1000003)), new(big.Int).MulRange(1, 25))
	words := strings.FieldsFunc("the cat, the dog; the end", func(r rune) bool { return !('a' <= r && r <= 'z') })
	cnt := map[string]int{}
	for _, w := range words {
		cnt[w]++
	}
	sort.Slice(words, func(i, j int) bool { return cnt[words[i]] > cnt[words[j]] || cnt[words[i]] == cnt[words[j]] && words[i] < words[j] })
	fmt.Println(words, regexp.MustCompile(`(\w)(\d+)`).ReplaceAllString("a12 b3", "$2$1"), utf8.RuneCountInString("äöü"))
	check(template.Must(template.New("t").Parse("{{range $i, $e := .}}{{$i}}={{$e | printf \"%03d\"}} {{end}}\n")).Execute(os.Stdout, []int{7, 8}))
	fmt.Println(binary.BigEndian.Uint32([]byte{1, 2, 3, 4}), time.Date(2026, 2, 28, 23, 0, 0, 0, time.UTC).Add(2*time.Hour).Format(time.RFC1123))

	exe, _ := os.Executable()
	cmd := exec.Command(exe, "child")
	cmd.Stdin, cmd.Env = strings.NewReader("to the child "), append(os.Environ(), "WORD=and back")
	out, err := cmd.Output()
	fmt.Println(string(out), err)
	var nf *notFound
	fmt.Println(errors.As(fmt.Errorf("deep: %w", &notFound{5}), &nf), nf)
	func() {
		defer func() { fmt.Println("caught", recover()) }()
		var m map[string]int
		m["x"] = 1
	}()
	runtime.GC()
	keep := make([][]byte, 0)
	for i := 0; i < 3000; i++ {
		b := make([]byte, 20000)
		if i%500 == 0 {
			keep = append(keep, b)
		}
	}
	fmt.Println(len(keep))
	os.RemoveAll(d)
	os.Exit(9)
}
