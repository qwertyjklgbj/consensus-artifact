package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"sync"

	"go.dedis.ch/kyber/v3/sign/bls"
	"go.dedis.ch/kyber/v3/sign/tbls"
)

var certLock sync.Mutex

func warmupParallelBroadcast(maxView int) {
	maxCV := certIndexForView(maxView)
	for cv := 1; cv <= maxCV; cv++ {
		certForCounter(cv)
	}
}

func certIndexForView(view int) int {
	if view < 0 {
		return 1
	}
	return view/n + 1
}

func certMessage(cert CERT) []byte {
	return []byte(strconv.Itoa(cert.CV) + "|" + cert.Tx)
}

func certForView(view int) CERT {
	return certForCounter(certIndexForView(view))
}

func certForCounter(cv int) CERT {
	certLock.Lock()
	defer certLock.Unlock()

	if cert, ok := certCache[cv]; ok {
		return cert
	}

	tx := fmt.Sprintf("%s#cv=%d", P, cv)
	cert := CERT{
		CV: cv,
		Tx: tx,
	}
	sigShares := make([][]byte, 0, 2*f+1)
	msg := certMessage(cert)
	for i := 0; i < 2*f+1; i++ {
		sig, err := tbls.Sign(suite, nodeTable[strconv.Itoa(i)].Sk, msg)
		if err != nil {
			log.Panic(err)
		}
		sigShares = append(sigShares, sig)
	}
	sigma, err := tbls.Recover(suite, pubPoly, msg, sigShares, 2*f+1, n)
	if err != nil {
		log.Panic(err)
	}
	cert.Sigma = sigma
	certCache[cv] = cert
	return cert
}

func encodeCert(cert CERT) string {
	b, err := json.Marshal(cert)
	if err != nil {
		log.Panic(err)
	}
	return string(b)
}

func decodeCert(payload string) (CERT, error) {
	var cert CERT
	err := json.Unmarshal([]byte(payload), &cert)
	return cert, err
}

func blockPayloadForView(view int) string {
	return encodeCert(certForView(view))
}

func verifyBlockCert(b BLOCK) bool {
	cert, err := decodeCert(b.P)
	if err != nil {
		return false
	}
	if cert.CV != certIndexForView(b.V) {
		return false
	}
	return bls.Verify(suite, pubPoly.Commit(), certMessage(cert), cert.Sigma) == nil
}
