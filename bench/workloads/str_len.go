package main

import "fmt"

func main() {
	a := make([]byte, 4096)
	b := make([]byte, 2048)
	var total uint64
	for k := 0; k < 250000; k++ {
		total += uint64(len(a)) + uint64(len(b))
	}
	fmt.Println(total)
}
