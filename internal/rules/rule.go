package rules

import (
	"github.com/VieiraGabrielAlexandre/open-sre/internal/evidence"
	"github.com/VieiraGabrielAlexandre/open-sre/internal/inventory"
	"github.com/VieiraGabrielAlexandre/open-sre/internal/scanner"
)

// Rule is an SRE maturity rule.
type Rule interface {
	Evaluate(s *scanner.Scanner, inv *inventory.Inventory) evidence.Finding
}
