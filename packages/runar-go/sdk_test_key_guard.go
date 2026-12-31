package runar

import "fmt"

// publishedTestKeyAddresses are the addresses of the test keys. The Rúnar SDKs ship these keys for tests, so anyone can spend coins sent to
// their addresses (F-1693). Every SDK holds the union of the seven key lists; the
// Go list has another CHARLIE.
var publishedTestKeyAddresses = map[string]bool{
	"1F3sAm6ZtwLAUnj7d38pGFxtP3RVEvtsbV": true, // ALICE
	"1DZ7fCVer2DBK7XvMQxvFc1hbXLRyunQM4": true, // BOB
	"1ANL9AEytMoMwB8uTBRWcK6JhUNs7PDbxC": true, // CHARLIE
	"1Ljov72Bymu55PFahaptQnHxy9yKg5PSQG": true, // DAVE
	"1FaUUmdrRT33RRtFbZTRwffysKmq1vxz2W": true, // EVE
	"1Q1pE5vPGEEMqRcVRMbtBK842Y6Pzo6nK9": true, // FRANK
	"18aF6pYXKDSXjXHpidt2G6okdVdBr8zA7z": true, // GRACE
	"16Syw4SugWs4siKbK8cuxJXM2ukh2GKpRi": true, // HEIDI
	"1KcDEAcEYgV661HME6Sb6h4kQotaCanyHb": true, // IVAN
	"1Mbsb8YKL3d38qyEom29NRzLcQc1ajYQNH": true, // JUDY
	"1HzqHQR7KRxPSAgNAA5Xy3F4WFerFkcnrf": true, // CHARLIE (Go)
}

// assertNotPublishedTestKey refuses to fund a mainnet deploy from a published
// test key. Only a deploy: a call is how coins get out of a contract.
func assertNotPublishedTestKey(network, address, context string) error {
	if network == "mainnet" && publishedTestKeyAddresses[address] {
		return fmt.Errorf("%s: the funding address %s belongs to a test key that the SDKs publish, "+
			"so anyone can spend its mainnet coins. Use a key of your own", context, address)
	}
	return nil
}
