package main

import (
	"fmt"
	"strings"
)

// strings.Builder is the idiomatic amortized append; `s += x` would be O(n^2).
func build(appends int64) string {
	var b strings.Builder
	for i := int64(0); i < appends; i++ {
		b.WriteString("abcdef")
	}
	return b.String()
}

func main() {
	var total int64
	for round := int64(0); round < 2200; round++ {
		total += int64(len(build(100000 + round)))
	}
	fmt.Println(total)
}
