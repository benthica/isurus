package main

import "fmt"

func main() {
	s := ""
	for i := 0; i < 30000; i++ {
		s += "ab"
	}
	fmt.Println(len(s))
}
