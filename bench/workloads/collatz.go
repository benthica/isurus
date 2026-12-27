package main

import "fmt"

func collatzSteps(start int64) int64 {
	n := start
	var steps int64
	for n > 1 {
		if n%2 == 0 {
			n /= 2
		} else {
			n = 3*n + 1
		}
		steps++
	}
	return steps
}

func main() {
	var total int64
	for i := int64(1); i <= 5000000; i++ {
		total += collatzSteps(i)
	}
	fmt.Println(total)
}
