package detector

import (
	"github.com/VieiraGabrielAlexandre/open-sre/internal/evidence"
	"github.com/VieiraGabrielAlexandre/open-sre/internal/scanner"
)

// DockerDetector detects Docker usage.
type DockerDetector struct{}

func (d *DockerDetector) Detect(s *scanner.Scanner) *evidence.Technology {
	tech := &evidence.Technology{Name: "Docker", Category: evidence.TechCategoryPlatform}
	score := 0

	if files := s.FindByName("Dockerfile"); len(files) > 0 {
		score += evidence.WeightStrong
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "file", Technology: "Docker", Source: "Dockerfile",
			File: files[0].RelPath, Value: "Dockerfile present", Weight: evidence.WeightStrong,
		})
	}

	for _, name := range []string{"docker-compose.yml", "docker-compose.yaml", "compose.yaml", "compose.yml"} {
		if files := s.FindByName(name); len(files) > 0 {
			score += evidence.WeightMedium
			tech.Evidence = append(tech.Evidence, evidence.Evidence{
				Type: "file", Technology: "Docker", Source: name,
				File: files[0].RelPath, Value: name + " present", Weight: evidence.WeightMedium,
			})
			break
		}
	}

	if files := s.FindByName(".dockerignore"); len(files) > 0 {
		score += evidence.WeightWeak
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "file", Technology: "Docker", Source: ".dockerignore",
			File: files[0].RelPath, Value: ".dockerignore present", Weight: evidence.WeightWeak,
		})
	}

	tech.Confidence = clamp(score)
	return tech
}

// KubernetesDetector detects Kubernetes manifests.
type KubernetesDetector struct{}

func (d *KubernetesDetector) Detect(s *scanner.Scanner) *evidence.Technology {
	tech := &evidence.Technology{Name: "Kubernetes", Category: evidence.TechCategoryPlatform}
	score := 0

	yamlFiles := append(s.FindByExt(".yaml"), s.FindByExt(".yml")...)

	for _, needle := range []string{"kind: Deployment", "kind: Service", "kind: Ingress"} {
		if matches := s.GrepIn(yamlFiles, needle); len(matches) > 0 {
			score += evidence.WeightStrong
			tech.Evidence = append(tech.Evidence, evidence.Evidence{
				Type: "manifest", Technology: "Kubernetes", Source: matches[0].File.RelPath,
				File: matches[0].File.RelPath, Line: matches[0].LineNum,
				Value: needle, Weight: evidence.WeightStrong,
			})
			break
		}
	}

	for _, needle := range []string{"readinessProbe", "livenessProbe"} {
		if matches := s.GrepIn(yamlFiles, needle); len(matches) > 0 {
			score += evidence.WeightMedium
			tech.Evidence = append(tech.Evidence, evidence.Evidence{
				Type: "manifest", Technology: "Kubernetes", Source: matches[0].File.RelPath,
				File: matches[0].File.RelPath, Line: matches[0].LineNum,
				Value: needle, Weight: evidence.WeightMedium,
			})
			break
		}
	}

	if files := s.FindByName("Chart.yaml"); len(files) > 0 {
		score += evidence.WeightMedium
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "file", Technology: "Kubernetes", Source: "Chart.yaml",
			File: files[0].RelPath, Value: "Helm Chart.yaml present", Weight: evidence.WeightMedium,
		})
	}

	if files := s.FindByName("kustomization.yaml"); len(files) > 0 {
		score += evidence.WeightMedium
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "file", Technology: "Kubernetes", Source: "kustomization.yaml",
			File: files[0].RelPath, Value: "kustomization.yaml present", Weight: evidence.WeightMedium,
		})
	}

	tech.Confidence = clamp(score)
	return tech
}

// CICDDetector detects CI/CD configuration.
type CICDDetector struct{}

func (d *CICDDetector) Detect(s *scanner.Scanner) *evidence.Technology {
	tech := &evidence.Technology{Name: "CI/CD", Category: evidence.TechCategoryCICD}
	score := 0

	// GitHub Actions
	for _, f := range s.Files {
		if len(f.RelPath) > 16 && f.RelPath[:17] == ".github/workflows" && f.Ext == ".yml" {
			score += evidence.WeightStrong
			tech.Evidence = append(tech.Evidence, evidence.Evidence{
				Type: "file", Technology: "CI/CD", Source: "GitHub Actions",
				File: f.RelPath, Value: "GitHub Actions workflow", Weight: evidence.WeightStrong,
			})
			break
		}
	}
	// also check with filepath prefix
	for _, f := range s.Files {
		if len(f.RelPath) >= 18 && f.RelPath[:18] == ".github/workflows/" && f.Ext == ".yml" {
			found := false
			for _, ev := range tech.Evidence {
				if ev.Source == "GitHub Actions" {
					found = true
					break
				}
			}
			if !found {
				score += evidence.WeightStrong
				tech.Evidence = append(tech.Evidence, evidence.Evidence{
					Type: "file", Technology: "CI/CD", Source: "GitHub Actions",
					File: f.RelPath, Value: "GitHub Actions workflow", Weight: evidence.WeightStrong,
				})
			}
			break
		}
	}

	if files := s.FindByName(".gitlab-ci.yml"); len(files) > 0 {
		score += evidence.WeightStrong
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "file", Technology: "CI/CD", Source: ".gitlab-ci.yml",
			File: files[0].RelPath, Value: "GitLab CI present", Weight: evidence.WeightStrong,
		})
	}

	if files := s.FindByName("Jenkinsfile"); len(files) > 0 {
		score += evidence.WeightStrong
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "file", Technology: "CI/CD", Source: "Jenkinsfile",
			File: files[0].RelPath, Value: "Jenkinsfile present", Weight: evidence.WeightStrong,
		})
	}

	tech.Confidence = clamp(score)
	return tech
}

// MessagingDetectors

// RabbitMQDetector detects RabbitMQ.
type RabbitMQDetector struct{}

func (d *RabbitMQDetector) Detect(s *scanner.Scanner) *evidence.Technology {
	tech := &evidence.Technology{Name: "RabbitMQ", Category: evidence.TechCategoryMessaging}
	score := 0

	goModFiles := s.FindByName("go.mod")
	if matches := s.GrepIn(goModFiles, "github.com/rabbitmq/amqp091-go"); len(matches) > 0 {
		score += evidence.WeightStrong
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "dependency", Technology: "RabbitMQ", Source: "go.mod",
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "github.com/rabbitmq/amqp091-go", Weight: evidence.WeightStrong,
		})
	}
	if matches := s.Grep("amqp://"); len(matches) > 0 {
		score += evidence.WeightMedium
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "config", Technology: "RabbitMQ", Source: matches[0].File.RelPath,
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "amqp://", Weight: evidence.WeightMedium,
		})
	}

	tech.Confidence = clamp(score)
	return tech
}

// KafkaDetector detects Apache Kafka.
type KafkaDetector struct{}

func (d *KafkaDetector) Detect(s *scanner.Scanner) *evidence.Technology {
	tech := &evidence.Technology{Name: "Kafka", Category: evidence.TechCategoryMessaging}
	score := 0

	goModFiles := s.FindByName("go.mod")
	for _, dep := range []string{"github.com/segmentio/kafka-go", "github.com/confluentinc/confluent-kafka-go"} {
		if matches := s.GrepIn(goModFiles, dep); len(matches) > 0 {
			score += evidence.WeightStrong
			tech.Evidence = append(tech.Evidence, evidence.Evidence{
				Type: "dependency", Technology: "Kafka", Source: "go.mod",
				File: matches[0].File.RelPath, Line: matches[0].LineNum,
				Value: dep, Weight: evidence.WeightStrong,
			})
			break
		}
	}
	if matches := s.Grep("KAFKA_BROKERS"); len(matches) > 0 {
		score += evidence.WeightMedium
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "config", Technology: "Kafka", Source: matches[0].File.RelPath,
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "KAFKA_BROKERS", Weight: evidence.WeightMedium,
		})
	}

	tech.Confidence = clamp(score)
	return tech
}

// AWSDetector detects AWS SDK usage.
type AWSDetector struct{}

func (d *AWSDetector) Detect(s *scanner.Scanner) *evidence.Technology {
	tech := &evidence.Technology{Name: "AWS", Category: evidence.TechCategoryCloud}
	score := 0

	goModFiles := s.FindByName("go.mod")
	if matches := s.GrepIn(goModFiles, "github.com/aws/aws-sdk-go"); len(matches) > 0 {
		score += evidence.WeightStrong
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "dependency", Technology: "AWS", Source: "go.mod",
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "github.com/aws/aws-sdk-go", Weight: evidence.WeightStrong,
		})
	}

	for _, needle := range []string{"AWS_REGION", "S3_BUCKET", "SQS_QUEUE_URL"} {
		if matches := s.Grep(needle); len(matches) > 0 {
			score += evidence.WeightWeak
			tech.Evidence = append(tech.Evidence, evidence.Evidence{
				Type: "config", Technology: "AWS", Source: matches[0].File.RelPath,
				File: matches[0].File.RelPath, Line: matches[0].LineNum,
				Value: needle, Weight: evidence.WeightWeak,
			})
		}
	}

	if matches := s.Grep(`provider "aws"`); len(matches) > 0 {
		score += evidence.WeightMedium
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "iac", Technology: "AWS", Source: matches[0].File.RelPath,
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: `provider "aws" in Terraform`, Weight: evidence.WeightMedium,
		})
	}

	tech.Confidence = clamp(score)
	return tech
}
