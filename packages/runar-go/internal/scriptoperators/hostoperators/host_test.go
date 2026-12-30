// Package hostoperators has a contract and no runar.TestMain, so its operators
// are Go's. It proves that this is refused, by Assert and by CompileCheck.
package hostoperators

import (
	"fmt"
	"strings"
	"testing"

	runar "github.com/icellan/runar/packages/runar-go"
)

func TestAContractOnGoOperatorsIsRefused(t *testing.T) {
	const want = "runs with Go's integer operators"
	if err := runar.CompileCheck("Host.runar.go"); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("CompileCheck: %v", err)
	}
	defer func() {
		if r := recover(); !strings.Contains(fmt.Sprint(r), want) {
			t.Errorf("Assert: %v", r)
		}
	}()
	(&Host{A: 4}).Check(2)
}
