package rules

import (
	"github.com/VieiraGabrielAlexandre/internal/evidence"
	"github.com/VieiraGabrielAlexandre/internal/inventory"
	"github.com/VieiraGabrielAlexandre/internal/scanner"
)

// Rule is an SRE maturity rule.
type Rule interface {
	Evaluate(s *scanner.Scanner, inv *inventory.Inventory) evidence.Finding
}
