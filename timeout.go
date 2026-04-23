package main

import (
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strconv"
	"time"

	"go.dedis.ch/kyber/v3"
	"go.dedis.ch/kyber/v3/sign/bls"
	"go.dedis.ch/kyber/v3/sign/tbls"
)

func startTimeoutExperiment() {
	fmt.Println(" ---------------------------------------------------------------------------------")
	fmt.Printf("timeout/new-view optimization experiment starts at view %d\n", cfg.TimeoutView)
	blocks, qcs := buildSyntheticChain(cfg.TimeoutView)
	time1 = time.Now()
	fmt.Println("start timeout time:", time1)

	nextLeader := nodeTable[strconv.Itoa((cfg.TimeoutView+1)%n)]
	for i := 0; i < n; i++ {
		height := highestQCHeightForReplica(i)
		tm := TIMEOUT{
			View:   cfg.TimeoutView,
			HighQC: qcs[height],
			HighB:  blocks[height+1],
			Height: height,
			Signer: i,
			Sigma:  signTimeoutMessage(nodeTable[strconv.Itoa(i)], cfg.TimeoutView, height),
			Addr:   nextLeader.Addr,
		}
		b, err := json.Marshal(tm)
		if err != nil {
			log.Panic(err)
		}
		go tcpDial(jointMessage(TIMEOUT1, b), nextLeader.Addr)
	}
}

func buildSyntheticChain(timeoutView int) ([]BLOCK, []QC) {
	maxHeight := timeoutView
	if maxHeight < 1 {
		maxHeight = 1
	}
	blocks := make([]BLOCK, maxHeight+1)
	qcs := make([]QC, maxHeight)

	prevHash := ""
	for v := 0; v <= maxHeight; v++ {
		blocks[v] = BLOCK{Preb: prevHash, P: blockPayloadForView(v), V: v, Deep: v}
		prevHash = hashBlock(blocks[v])
		if v < maxHeight {
			qcs[v] = QC{
				B:     blocks[v],
				Sigma: recoverThresholdSignature(blocks[v]),
			}
		}
	}
	return blocks, qcs
}

func recoverThresholdSignature(b BLOCK) []byte {
	mes := []byte(b.Preb + b.P + strconv.Itoa(b.V))
	sigShares := make([][]byte, 0, 2*f+1)
	for i := 0; i < 2*f+1; i++ {
		sig, err := tbls.Sign(suite, nodeTable[strconv.Itoa(i)].Sk, mes)
		if err != nil {
			log.Panic(err)
		}
		sigShares = append(sigShares, sig)
	}
	sigma, err := tbls.Recover(suite, pubPoly, mes, sigShares, 2*f+1, n)
	if err != nil {
		log.Panic(err)
	}
	return sigma
}

func highestQCHeightForReplica(index int) int {
	if cfg.TimeoutSkew == 0 {
		return cfg.TimeoutView - 1
	}
	if index >= n-cfg.TimeoutSkew {
		if cfg.TimeoutView-2 >= 0 {
			return cfg.TimeoutView - 2
		}
		return 0
	}
	return cfg.TimeoutView - 1
}

func timeoutMessage(view int) []byte {
	return []byte("timeout|" + strconv.Itoa(view))
}

func signTimeoutMessage(node Node, view, height int) []byte {
	msg := timeoutMessage(view)
	sigPrimary, err := bls.Sign(suite, node.Sk.V, msg)
	if err != nil {
		log.Panic(err)
	}
	sigAux, err := bls.Sign(suite, node.AuxSk.V, msg)
	if err != nil {
		log.Panic(err)
	}

	primaryPoint := mustPointFromBytes(sigPrimary)
	auxPoint := mustPointFromBytes(sigAux)
	scaledPrimary := suite.G1().Point().Mul(suite.G1().Scalar().SetInt64(int64(height)), primaryPoint)
	sigPoint := suite.G1().Point().Add(scaledPrimary, auxPoint)
	out, err := sigPoint.MarshalBinary()
	if err != nil {
		log.Panic(err)
	}
	return out
}

func mustPointFromBytes(sig []byte) kyber.Point {
	point := suite.G1().Point()
	if err := point.UnmarshalBinary(sig); err != nil {
		log.Panic(err)
	}
	return point
}

func aggregateTimeoutEvidence(view int, msgs map[int]TIMEOUT) (EVIDENCE, QC, BLOCK) {
	aggSigPoint := suite.G1().Point().Null()
	heightGroups := make(map[int][]int)
	var highQC QC
	var highB BLOCK
	highest := -1

	for _, msg := range msgs {
		aggSigPoint = aggSigPoint.Add(aggSigPoint, mustPointFromBytes(msg.Sigma))
		heightGroups[msg.Height] = append(heightGroups[msg.Height], msg.Signer)
		if msg.Height > highest {
			highest = msg.Height
			highQC = msg.HighQC
			highB = msg.HighB
		}
	}

	groups := make([]EvidenceGroup, 0, len(heightGroups))
	for height, signers := range heightGroups {
		sort.Ints(signers)
		groups = append(groups, EvidenceGroup{Height: height, Signers: signers})
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].Height < groups[j].Height })

	aggSig, err := aggSigPoint.MarshalBinary()
	if err != nil {
		log.Panic(err)
	}
	return EVIDENCE{View: view, AggSig: aggSig, Groups: groups}, highQC, highB
}

func combinedPublicKey(height, signer int) kyber.Point {
	pk1 := pubPoly.Eval(signer).V
	pk2 := auxPubPoly.Eval(signer).V
	scaledPk1 := suite.G2().Point().Mul(suite.G2().Scalar().SetInt64(int64(height)), pk1)
	return suite.G2().Point().Add(scaledPk1, pk2)
}

func verifyEvidence(e EVIDENCE) bool {
	aggPK := suite.G2().Point().Null()
	for _, group := range e.Groups {
		for _, signer := range group.Signers {
			aggPK = aggPK.Add(aggPK, combinedPublicKey(group.Height, signer))
		}
	}
	return bls.Verify(suite, aggPK, timeoutMessage(e.View), e.AggSig) == nil
}

func (p *bft) handleTIMEOUT(content []byte) {
	msg := new(TIMEOUT)
	if err := json.Unmarshal(content, msg); err != nil {
		log.Panic(err)
	}
	if p.Node.Index != (msg.View+1)%n {
		return
	}
	p.lock.Lock()
	defer p.lock.Unlock()

	if p.timeoutPool[msg.View] == nil {
		p.timeoutPool[msg.View] = make(map[int]TIMEOUT)
	}
	if _, exists := p.timeoutPool[msg.View][msg.Signer]; exists {
		return
	}
	if !verifyTimeoutMessage(*msg) {
		return
	}
	p.rememberBlock(msg.HighB)
	p.rememberQC(msg.HighQC)

	p.timeoutPool[msg.View][msg.Signer] = *msg
	if len(p.timeoutPool[msg.View]) < n-f || p.isbroadcast[msg.View] {
		return
	}

	evidence, highQC, highB := aggregateTimeoutEvidence(msg.View, p.timeoutPool[msg.View])
	proposal := BLOCK{
		Preb: hashBlock(highB),
		P:    blockPayloadForView(msg.View + 1),
		V:    msg.View + 1,
		Deep: highB.Deep + 1,
	}
	newView := NEWVIEW{
		View:     msg.View,
		HighQC:   highQC,
		HighB:    highB,
		B:        proposal,
		Evidence: evidence,
		Addr:     p.Node.Addr,
	}
	packet, err := json.Marshal(newView)
	if err != nil {
		log.Panic(err)
	}
	p.isbroadcast[msg.View] = true
	p.verified[msg.View] = true
	p.acks[msg.View] = map[int]bool{p.Node.Index: true}
	p.broadcast(NEWVIEW1, packet)
}

func verifyTimeoutMessage(msg TIMEOUT) bool {
	if msg.Height != msg.HighQC.B.V {
		return false
	}
	if msg.HighB.V != msg.HighQC.B.V+1 {
		return false
	}
	if !verifyBlockCert(msg.HighB) {
		return false
	}
	if msg.HighQC.B.V >= 0 {
		if !verifyBlockCert(msg.HighQC.B) {
			return false
		}
		if err := bls.Verify(suite, pubPoly.Commit(), []byte(msg.HighQC.B.Preb+msg.HighQC.B.P+strconv.Itoa(msg.HighQC.B.V)), msg.HighQC.Sigma); err != nil {
			return false
		}
	}
	return bls.Verify(suite, combinedPublicKey(msg.Height, msg.Signer), timeoutMessage(msg.View), msg.Sigma) == nil
}

func (p *bft) handleNEWVIEW(content []byte) {
	msg := new(NEWVIEW)
	if err := json.Unmarshal(content, msg); err != nil {
		log.Panic(err)
	}

	if p.verified[msg.View] {
		return
	}
	p.rememberBlock(msg.HighB)
	p.rememberBlock(msg.B)
	p.rememberQC(msg.HighQC)
	if msg.HighB.V != msg.HighQC.B.V+1 {
		return
	}
	if !verifyBlockCert(msg.B) || !verifyBlockCert(msg.HighB) {
		return
	}
	if msg.B.Preb != hashBlock(msg.HighB) {
		return
	}
	if !verifyEvidence(msg.Evidence) {
		return
	}
	if err := bls.Verify(suite, pubPoly.Commit(), []byte(msg.HighQC.B.Preb+msg.HighQC.B.P+strconv.Itoa(msg.HighQC.B.V)), msg.HighQC.Sigma); err != nil {
		return
	}

	p.verified[msg.View] = true
	p.recordVote(msg.HighQC, msg.B)
	ack := NEWVIEWACK{View: msg.View, Signer: p.Node.Index}
	packet, err := json.Marshal(ack)
	if err != nil {
		log.Panic(err)
	}
	tcpDial(jointMessage(NEWVIEWACK1, packet), msg.Addr)
}

func (p *bft) handleNEWVIEWACK(content []byte) {
	msg := new(NEWVIEWACK)
	if err := json.Unmarshal(content, msg); err != nil {
		log.Panic(err)
	}
	if p.Node.Index != (msg.View+1)%n {
		return
	}

	p.lock.Lock()
	defer p.lock.Unlock()
	if p.acks[msg.View] == nil {
		p.acks[msg.View] = make(map[int]bool)
	}
	p.acks[msg.View][msg.Signer] = true
	if len(p.acks[msg.View]) >= n {
		time2 = time.Since(time1)
		finishExperiment("finish timeout/new-view view %d, verified by %d replicas, cost time(ms): %d", msg.View, len(p.acks[msg.View]), time2.Milliseconds())
	}
}
