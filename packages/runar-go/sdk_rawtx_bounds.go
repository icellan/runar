package runar

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/bsv-blockchain/go-sdk/transaction"
)

// errRawTxTooShort is returned when a raw transaction declares more bytes than
// it carries.
var errRawTxTooShort = errors.New("raw transaction: a declared length runs past the end of the transaction")

// parseRawTxBounded parses a hex raw transaction like go-sdk's
// transaction.NewTransactionFromHex, after checking every declared length
// against the bytes that are actually there (F-0328).
func parseRawTxBounded(txHex string) (*transaction.Transaction, error) {
	b, err := hex.DecodeString(txHex)
	if err != nil {
		return nil, err
	}
	return parseRawTxBytesBounded(b)
}

// parseRawTxBytesBounded is parseRawTxBounded for raw bytes
// (transaction.NewTransactionFromBytes).
//
// F-0328: go-sdk's parser allocates `make([]byte, l)` for a script with l read
// straight from a varint, before reading any of it. A hostile 0xff length of
// 2^63 or more panicked the caller ("makeslice: len out of range"), and 0xfe
// 2^31 allocated 2 GiB before failing. checkRawTxBounds walks the same layout
// (plain and BIP-239 extended format) without allocating, so the upstream
// parser only ever sees lengths that fit.
func parseRawTxBytesBounded(b []byte) (*transaction.Transaction, error) {
	if err := checkRawTxBounds(b); err != nil {
		return nil, err
	}
	return transaction.NewTransactionFromBytes(b)
}

// checkRawTxBounds mirrors go-sdk v1.2.21 Transaction.ReadFrom and refuses any
// field, count or script length that does not fit in the remaining bytes. It
// does not decide anything else; the upstream parser still does the parse.
func checkRawTxBounds(b []byte) error {
	pos := 0
	need := func(n uint64) error {
		if n > uint64(len(b)-pos) {
			return errRawTxTooShort
		}
		pos += int(n)
		return nil
	}
	varInt := func() (uint64, error) {
		if err := need(1); err != nil {
			return 0, err
		}
		var size uint64
		switch b[pos-1] {
		case 0xff:
			size = 8
		case 0xfe:
			size = 4
		case 0xfd:
			size = 2
		default:
			return uint64(b[pos-1]), nil
		}
		start := pos
		if err := need(size); err != nil {
			return 0, err
		}
		var buf [8]byte
		copy(buf[:], b[start:pos])
		return binary.LittleEndian.Uint64(buf[:]), nil
	}
	script := func() error {
		l, err := varInt()
		if err != nil {
			return err
		}
		return need(l)
	}

	if err := need(4); err != nil { // version
		return err
	}
	inCount, err := varInt()
	if err != nil {
		return err
	}
	extended := false
	var outCount uint64
	outCountRead := false
	if inCount == 0 {
		if outCount, err = varInt(); err != nil {
			return err
		}
		outCountRead = true
		if outCount == 0 {
			start := pos
			if err := need(4); err != nil { // locktime, or the EF marker tail
				return err
			}
			if binary.BigEndian.Uint32(b[start:pos]) != 0xEF {
				return nil
			}
			extended = true
			outCountRead = false
			if inCount, err = varInt(); err != nil {
				return err
			}
		}
	}
	for i := uint64(0); i < inCount; i++ {
		if err := need(36); err != nil { // outpoint
			return err
		}
		if err := script(); err != nil { // unlocking script
			return err
		}
		if err := need(4); err != nil { // sequence
			return err
		}
		if extended {
			if err := need(8); err != nil { // source satoshis
				return err
			}
			if err := script(); err != nil { // source locking script
				return err
			}
		}
	}
	if !outCountRead {
		if outCount, err = varInt(); err != nil {
			return err
		}
	}
	for i := uint64(0); i < outCount; i++ {
		if err := need(8); err != nil {
			return err
		}
		if err := script(); err != nil {
			return err
		}
	}
	if err := need(4); err != nil { // locktime
		return fmt.Errorf("%w (locktime)", err)
	}
	return nil
}
