package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"sync"
	"time"

	"go.dedis.ch/kyber/v3/sign/bls"
	"go.dedis.ch/kyber/v3/sign/tbls"
)

type bft struct {
	Node         Node
	lock         sync.Mutex
	signs        [][]byte
	messagePool1 map[string]bool
	issend       map[int]bool
	isbroadcast  map[int]bool
	votedBlocks  map[int]string
	timeoutPool  map[int]map[int]TIMEOUT
	timeoutStart map[int]bool
	acks         map[int]map[int]bool
	verified     map[int]bool
	blocks       map[string]BLOCK
	qcs          map[string]QC
	determined   map[string]bool
	highestQC    QC
	lockedHash   string
	lockedView   int
	highestDetermView int
	currentView  int
}

func NewBFT(node Node) *bft {
	p := new(bft)
	p.Node = node
	p.messagePool1 = make(map[string]bool)
	p.isbroadcast = make(map[int]bool)
	p.issend = make(map[int]bool)
	p.votedBlocks = make(map[int]string)
	p.timeoutPool = make(map[int]map[int]TIMEOUT)
	p.timeoutStart = make(map[int]bool)
	p.acks = make(map[int]map[int]bool)
	p.verified = make(map[int]bool)
	p.blocks = make(map[string]BLOCK)
	p.qcs = make(map[string]QC)
	p.determined = make(map[string]bool)
	p.highestQC = QC{B: genesisBlock(), Sigma: []byte("")}
	p.lockedView = -1
	p.highestDetermView = -1
	return p
}

func (p *bft) handleRequest(data []byte) {
	cmd, content := splitMessage(data)
	switch command(cmd) {
	case COMMIT1:
		p.handleCOMMIT(content)
	case TIMEOUT1:
		p.handleTIMEOUT(content)
	case NEWVIEW1:
		p.handleNEWVIEW(content)
	case NEWVIEWACK1:
		p.handleNEWVIEWACK(content)
	}
}

func (p *bft) handleCOMMIT(content []byte) {
	r := new(COMMIT)
	err := json.Unmarshal(content, r)
	if err != nil {
		log.Panic(err)
	}
	p.lock.Lock()
	p.rememberBlock(r.B)
	if r.QC.B.V >= 0 {
		p.rememberQC(r.QC)
	}
	p.ensureView(r.B.V)
	p.lock.Unlock()

	if r.QC.B.V <= cfg.Views {
		var flag bool = true
		err1 := tbls.Verify(suite, pubPoly, []byte(r.B.Preb+r.B.P+strconv.Itoa(r.B.V)), r.Sigmai)
		if err1 != nil {
			fmt.Println("err1:", err1, r.B.V)
			flag = false
		}
		if !verifyBlockCert(r.B) {
			fmt.Println("invalid cert payload:", r.B.V)
			flag = false
		}
		if r.QC.B.V >= 0 {
			if !verifyBlockCert(r.QC.B) {
				fmt.Println("invalid parent cert payload:", r.QC.B.V)
				flag = false
			}
			err2 := bls.Verify(suite, pubPoly.Commit(), []byte(r.QC.B.Preb+r.QC.B.P+strconv.Itoa(r.QC.B.V)), []byte(r.QC.Sigma))
			if err2 != nil {
				fmt.Println("err2:", err2)
				flag = false
			}
		}
		if flag {
			if p.Node.NodeID[1:] != strconv.Itoa(r.B.V%n) {
				p.lock.Lock()
				canVote := p.canVoteForBlock(r.QC, r.B)
				alreadySent := p.issend[r.B.V]
				p.lock.Unlock()
				if canVote && !alreadySent {
					if r.QC.B.V == cfg.Views-1 {
						time2 = time.Since(time1)
						finishExperiment("finish %d views, cost time(ms): %d", cfg.Views, time2.Milliseconds())
					}
					sign, _ := tbls.Sign(suite, p.Node.Sk, []byte(r.B.Preb+r.B.P+strconv.Itoa(r.B.V)))
					C := COMMIT{r.QC, r.B, sign, r.Addr}
					b, err := json.Marshal(C)
					if err != nil {
						log.Panic(err)
					}
					message := jointMessage(COMMIT1, b)
					tcpDial(message, r.Addr)
					p.lock.Lock()
					p.recordVote(r.QC, r.B)
					p.issend[r.B.V] = true
					p.lock.Unlock()
				}
			} else {
				hash := sha256.Sum256(content)
				d := hex.EncodeToString(hash[:])
				if !p.messagePool1[d] && !p.isbroadcast[r.B.V] {
					p.messagePool1[d] = true
					p.signs = append(p.signs, []byte(r.Sigmai))

				}
				p.lock.Lock()
				if !p.isbroadcast[r.B.V] && len(p.signs) >= 2*f+1 {
					fmt.Println(r.B.V)
					mes := []byte(r.B.Preb + r.B.P + strconv.Itoa(r.B.V))
					tsign, _ := tbls.Recover(suite, pubPoly, mes, p.signs, 2*f+1, n)
					if err != nil {
						fmt.Println("errr:", r.B.V, err)
					}
					QC := QC{r.B, tsign}
					p.rememberQC(QC)
					hash := sha256.Sum256(mes)
					pre := hex.EncodeToString(hash[:])
					newPayload := blockPayloadForView(r.B.V + 1)
					sign, err := tbls.Sign(suite, p.Node.Sk, []byte(pre+newPayload+strconv.Itoa(r.B.V+1)))
					if err != nil {
						fmt.Println(err)
					}
					newB := BLOCK{pre, newPayload, r.B.V + 1, r.B.Deep + 1}
					C := COMMIT{QC, newB, sign, nodeTable[strconv.Itoa((r.B.V+1)%n)].Addr}
					b, err := json.Marshal(C)
					if err != nil {
						log.Panic(err)
					}
					p.broadcast(COMMIT1, b)
					p.isbroadcast[r.B.V] = true
					p.signs = p.signs[0:0]
				}
				p.lock.Unlock()
			}
		}
	}
}

func (p *bft) broadcast(cmd command, content []byte) {
	for i := range nodeTable {
		message := jointMessage(cmd, content)
		go tcpDial(message, nodeTable[i].Addr)
	}
}

func hashBlock(b BLOCK) string {
	hash := sha256.Sum256([]byte(b.Preb + b.P + strconv.Itoa(b.V)))
	return hex.EncodeToString(hash[:])
}
