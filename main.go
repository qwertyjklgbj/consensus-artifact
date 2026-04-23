package main

import (
	"fmt"
	"strconv"
	"time"
)
var time1 time.Time
var time2 time.Duration

func main() {
	initExperiment()
	fmt.Println("key paris are being generated...")
	nodeTable = make(map[string]Node)
	priShares := priPoly.Shares(n)
	auxShares := auxPriPoly.Shares(n)
	for i := 0; i < n; i++ {
		port := cfg.BasePort + i
		nodeTable[strconv.Itoa(i)] = Node{
			NodeID: "N" + strconv.Itoa(i),
			Addr:   "127.0.0.1:" + strconv.Itoa(port),
			Sk:     priShares[i],
			AuxSk:  auxShares[i],
			Index:  i,
		}
	}
	for i := 0; i < n; i++ {
		p := NewBFT(nodeTable[strconv.Itoa(i)])
		go p.tcpListen()
		time.Sleep(100 * time.Millisecond)
	}
	maxView := cfg.Views
	if cfg.TimeoutView+1 > maxView {
		maxView = cfg.TimeoutView + 1
	}
	warmupParallelBroadcast(maxView)

	switch cfg.Mode {
	case "agreement":
		start()
	case "timeout-opt":
		startTimeoutExperiment()
	default:
		fmt.Println("unsupported mode:", cfg.Mode)
		return
	}

	<-experimentDone
}
