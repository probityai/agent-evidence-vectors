package corpusreaders_test

import "testing"

func TestVerificationFeeCommittedCorpusIsClean(t *testing.T) {
	rlCommittedCorpusIsClean(t, "vectors-verification-fee", 13, 40)
}

func TestVerificationFeeReaderDerivesRatherThanEchoes(t *testing.T) {
	rlReaderDerivesRatherThanEchoes(t, "vectors-verification-fee")
}
