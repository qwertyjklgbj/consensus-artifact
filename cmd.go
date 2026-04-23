package main

type BLOCK struct {
	Preb string
	P    string
	V    int
	Deep int
}

type QC struct {
	B     BLOCK
	Sigma []byte
}

type CERT struct {
	CV    int
	Tx    string
	Sigma []byte
}

type COMMIT struct {
	QC     QC
	B      BLOCK
	Sigmai []byte
	Addr   string
}

type TIMEOUT struct {
	View   int
	HighQC QC
	HighB  BLOCK
	Height int
	Signer int
	Sigma  []byte
	Addr   string
}

type EvidenceGroup struct {
	Height  int
	Signers []int
}

type EVIDENCE struct {
	View   int
	AggSig []byte
	Groups []EvidenceGroup
}

type NEWVIEW struct {
	View     int
	HighQC   QC
	HighB    BLOCK
	B        BLOCK
	Evidence EVIDENCE
	Addr     string
}

type NEWVIEWACK struct {
	View   int
	Signer int
}

const prefixCMDLength = 12

type command string

const (
	COMMIT1     command = "commit"
	TIMEOUT1    command = "timeout"
	NEWVIEW1    command = "newview"
	NEWVIEWACK1 command = "newviewack"
)

func jointMessage(cmd command, content []byte) []byte {
	b := make([]byte, prefixCMDLength)
	for i, v := range []byte(cmd) {
		b[i] = v
	}
	joint := make([]byte, 0)
	joint = append(b, content...)
	return joint
}

func splitMessage(message []byte) (cmd string, content []byte) {
	cmdBytes := message[:prefixCMDLength]
	newCMDBytes := make([]byte, 0)
	for _, v := range cmdBytes {
		if v != byte(0) {
			newCMDBytes = append(newCMDBytes, v)
		}
	}
	cmd = string(newCMDBytes)
	content = message[prefixCMDLength:]
	return
}
