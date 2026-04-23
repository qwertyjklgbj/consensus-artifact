package main

func batch(proposal string, times int) (p string) {
	p = ""
	for i := 0; i < times; i++ {
		p += proposal
	}
	return p
}
