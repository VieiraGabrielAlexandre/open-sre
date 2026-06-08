package inventory

import (
	"github.com/VieiraGabrielAlexandre/open-sre/internal/detector"
	"github.com/VieiraGabrielAlexandre/open-sre/internal/evidence"
	"github.com/VieiraGabrielAlexandre/open-sre/internal/scanner"
)

const minConfidence = 10

// Inventory holds all detected technologies.
type Inventory struct {
	Technologies []evidence.Technology
}

// Build runs all detectors against the scanner and returns an Inventory.
func Build(s *scanner.Scanner) *Inventory {
	detectors := []detector.Detector{
		// Languages
		&detector.GoDetector{},
		&detector.NodeDetector{},
		&detector.PythonDetector{},
		&detector.PHPDetector{},
		&detector.JavaDetector{},
		// Frameworks
		&detector.GinDetector{},
		&detector.EchoDetector{},
		&detector.FiberDetector{},
		&detector.GorillaMuxDetector{},
		&detector.CobraDetector{},
		&detector.ExpressDetector{},
		&detector.FastAPIDetector{},
		&detector.LaravelDetector{},
		&detector.NestJSDetector{},
		// Databases
		&detector.PostgresDetector{},
		&detector.MySQLDetector{},
		&detector.MongoDBDetector{},
		&detector.RedisDetector{},
		// Messaging
		&detector.RabbitMQDetector{},
		&detector.KafkaDetector{},
		// Platform
		&detector.DockerDetector{},
		&detector.KubernetesDetector{},
		&detector.CICDDetector{},
		// Cloud
		&detector.AWSDetector{},
	}

	inv := &Inventory{}
	for _, d := range detectors {
		tech := d.Detect(s)
		if tech != nil && tech.Confidence >= minConfidence {
			inv.Technologies = append(inv.Technologies, *tech)
		}
	}
	return inv
}

// Has returns true if the inventory contains a technology by name.
func (inv *Inventory) Has(name string) bool {
	for _, t := range inv.Technologies {
		if t.Name == name {
			return true
		}
	}
	return false
}

// Get returns the technology by name.
func (inv *Inventory) Get(name string) *evidence.Technology {
	for i := range inv.Technologies {
		if inv.Technologies[i].Name == name {
			return &inv.Technologies[i]
		}
	}
	return nil
}
