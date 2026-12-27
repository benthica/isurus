package main

import (
	"fmt"
	"strings"
)

func main() {
	var b strings.Builder
	hits := 0
	for i := 0; i < 20000; i++ {
		b.WriteString("abcdefgh")
		if strings.Contains(b.String(), "ghz") {
			hits++
		}
	}
	fmt.Println(b.Len() + hits)
}
