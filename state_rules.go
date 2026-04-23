package main

import "strconv"

func genesisBlock() BLOCK {
	return BLOCK{Preb: "", P: "", V: -1, Deep: -1}
}

func (p *bft) rememberBlock(b BLOCK) string {
	hash := hashBlock(b)
	p.blocks[hash] = b
	return hash
}

func (p *bft) rememberQC(qc QC) {
	if qc.B.V < 0 {
		return
	}
	hash := p.rememberBlock(qc.B)
	p.qcs[hash] = qc
	if qc.B.V > p.highestQC.B.V {
		p.highestQC = qc
	}
	p.tryDetermine(hash)
}

func (p *bft) blockByHash(hash string) (BLOCK, bool) {
	if hash == "" {
		return genesisBlock(), true
	}
	b, ok := p.blocks[hash]
	return b, ok
}

func (p *bft) blockDirectlyExtends(child BLOCK, parent BLOCK) bool {
	return child.V == parent.V+1 && child.Preb == hashBlock(parent)
}

func (p *bft) ensureView(v int) {
	if v > p.currentView {
		p.currentView = v
	}
}

func (p *bft) canVoteForBlock(parentQC QC, b BLOCK) bool {
	if b.V < p.currentView {
		return false
	}
	if certIndexForView(b.V) != certIndexForView(parentQC.B.V+1) && parentQC.B.V >= 0 {
		return false
	}

	childHash := hashBlock(b)
	if prior, voted := p.votedBlocks[b.V]; voted && prior != childHash {
		return false
	}

	if p.lockedHash == "" {
		return true
	}

	lockedBlock, ok := p.blockByHash(p.lockedHash)
	if !ok {
		return true
	}
	if p.blockDirectlyExtends(b, lockedBlock) || b.Preb == hashBlock(lockedBlock) {
		return true
	}

	if parentQC.B.V >= 0 && parentQC.B.V > lockedBlock.V && p.blockDirectlyExtends(b, parentQC.B) {
		return true
	}
	return false
}

func (p *bft) recordVote(parentQC QC, b BLOCK) {
	hash := p.rememberBlock(b)
	p.votedBlocks[b.V] = hash
	p.ensureView(b.V + 1)

	if parentQC.B.V >= 0 && p.highestQC.B.V == parentQC.B.V && p.blockDirectlyExtends(b, parentQC.B) {
		if b.V > p.lockedView {
			p.lockedHash = hash
			p.lockedView = b.V
		}
	}
}

func (p *bft) tryDetermine(blockHash string) {
	if blockHash == "" || blockHash != p.lockedHash {
		return
	}
	if _, ok := p.qcs[blockHash]; !ok {
		return
	}
	p.determineBranch(blockHash)
}

func (p *bft) determineBranch(blockHash string) {
	current := blockHash
	for current != "" {
		b, ok := p.blocks[current]
		if !ok {
			return
		}
		if p.determined[current] {
			return
		}
		p.determined[current] = true
		if b.V > p.highestDetermView {
			p.highestDetermView = b.V
		}
		current = b.Preb
	}
}

func (p *bft) safeParentForProposal(parentQC QC) BLOCK {
	if parentQC.B.V >= 0 {
		return parentQC.B
	}
	return genesisBlock()
}

func (p *bft) shouldFinishOnQC(qc QC) bool {
	return qc.B.V == cfg.Views-1
}

func blockLabel(b BLOCK) string {
	return "v=" + strconv.Itoa(b.V)
}
