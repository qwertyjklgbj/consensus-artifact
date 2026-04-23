package main

import (
	"fmt"

	"go.dedis.ch/kyber/v3/share"
)

type Node struct {
	NodeID string
	Addr   string
	Sk     *share.PriShare
	AuxSk  *share.PriShare
	Index  int
}

func getnodecount() int {
	fmt.Println("input nodes' number:")
	var nodecount int
	_, err := fmt.Scanf("%d", &nodecount)
	if err != nil {
		fmt.Println(err)
	}
	return nodecount
}
