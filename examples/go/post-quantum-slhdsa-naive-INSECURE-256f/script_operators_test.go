package contract

import (
	"testing"

	runar "github.com/icellan/runar/packages/runar-go"
)

// The contract's operators follow Script in these tests, not Go.
func TestMain(m *testing.M) { runar.TestMain(m) }
