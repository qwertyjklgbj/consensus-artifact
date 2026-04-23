package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"sync"

	"go.dedis.ch/kyber/v3/pairing/bn256"
	"go.dedis.ch/kyber/v3/share"
)

type Config struct {
	Mode         string
	Nodes        int
	Views        int
	PayloadBytes int
	BatchSize    int
	TimeoutView  int
	TimeoutSkew  int
	BasePort     int
}

var (
	cfg            Config
	suite          = bn256.NewSuite()
	secret         = suite.G1().Scalar().Pick(suite.RandomStream())
	auxSecret      = suite.G1().Scalar().Pick(suite.RandomStream())
	priPoly        *share.PriPoly
	pubPoly        *share.PubPoly
	auxPriPoly     *share.PriPoly
	auxPubPoly     *share.PubPoly
	n              int
	f              int
	nodeTable      map[string]Node
	P              string
	certCache      map[int]CERT
	experimentDone chan struct{}
	finishOnce     sync.Once
)

func initExperiment() {
	cfg = parseConfig()
	n = cfg.Nodes
	f = (n - 1) / 3

	priPoly = share.NewPriPoly(suite.G2(), f+1, secret, suite.RandomStream())
	pubPoly = priPoly.Commit(suite.G2().Point().Base())
	auxPriPoly = share.NewPriPoly(suite.G2(), f+1, auxSecret, suite.RandomStream())
	auxPubPoly = auxPriPoly.Commit(suite.G2().Point().Base())

	P = batch(strings.Repeat("x", cfg.PayloadBytes), cfg.BatchSize)
	certCache = make(map[int]CERT)
	experimentDone = make(chan struct{})
}

func parseConfig() Config {
	var parsed Config
	flag.StringVar(&parsed.Mode, "mode", "agreement", "agreement or timeout-opt")
	flag.IntVar(&parsed.Nodes, "nodes", 0, "number of nodes to simulate; if omitted, read from stdin")
	flag.IntVar(&parsed.Views, "views", 100, "number of views to run in agreement mode")
	flag.IntVar(&parsed.PayloadBytes, "payload-bytes", 0, "proposal payload size before batching (e.g. 0 or 256)")
	flag.IntVar(&parsed.BatchSize, "batch-size", 400, "number of payloads per batch")
	flag.IntVar(&parsed.TimeoutView, "timeout-view", 50, "view at which timeout/new-view is triggered in timeout-opt mode")
	flag.IntVar(&parsed.TimeoutSkew, "timeout-skew", 0, "number of replicas that report one view lower in timeout-opt mode")
	flag.IntVar(&parsed.BasePort, "base-port", 6000, "starting localhost port for simulated replicas")
	flag.Parse()

	if parsed.Nodes == 0 {
		parsed.Nodes = getnodecount()
	}
	if parsed.Nodes < 4 {
		fmt.Println("nodes must be at least 4")
		os.Exit(1)
	}
	if parsed.Views < 1 {
		fmt.Println("views must be positive")
		os.Exit(1)
	}
	if parsed.BatchSize < 1 {
		fmt.Println("batch-size must be positive")
		os.Exit(1)
	}
	if parsed.TimeoutView < 1 {
		parsed.TimeoutView = 1
	}
	if parsed.BasePort < 1024 {
		fmt.Println("base-port must be at least 1024")
		os.Exit(1)
	}
	if parsed.TimeoutSkew < 0 {
		parsed.TimeoutSkew = 0
	}
	maxSkew := (parsed.Nodes - 1) / 3
	if parsed.TimeoutSkew > maxSkew {
		parsed.TimeoutSkew = maxSkew
	}
	return parsed
}

func finishExperiment(format string, args ...any) {
	finishOnce.Do(func() {
		fmt.Printf(format+"\n", args...)
		close(experimentDone)
	})
}
