package main

import "fmt"

func main() {
	var total int64
	for i := int64(1); i <= 908; i++ {
		x := i
		y := i + 19350
		total += x * y
	}
	fmt.Println(total)
}
