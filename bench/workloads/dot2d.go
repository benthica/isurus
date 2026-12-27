package main

import "fmt"

func main() {
	var sum int64
	for i := int64(0); i < 18000; i++ {
		for j := int64(0); j < 18000; j++ {
			sum += ((i*3 + j) % 97) * ((j*5 + i) % 89)
		}
	}
	fmt.Println(sum)
}
