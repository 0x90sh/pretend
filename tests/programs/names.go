package main

type shop struct{ sum int }

//go:noinline
func (s *shop) sell(n int) { s.sum += s.price(n) }

//go:noinline
func (s shop) price(n int) int { return n*10 + s.sum }

func main() {
	s := shop{}
	s.sell(4)
	s.sell(5)
	println("sum", s.sum)
}
