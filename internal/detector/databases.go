package detector

import (
	"github.com/VieiraGabrielAlexandre/open-sre/internal/evidence"
	"github.com/VieiraGabrielAlexandre/open-sre/internal/scanner"
)

// PostgresDetector detects PostgreSQL usage.
type PostgresDetector struct{}

func (d *PostgresDetector) Detect(s *scanner.Scanner) *evidence.Technology {
	tech := &evidence.Technology{Name: "PostgreSQL", Category: evidence.TechCategoryDatabase}
	score := 0

	goModFiles := s.FindByName("go.mod")
	for _, dep := range []string{"github.com/jackc/pgx", "github.com/lib/pq", "gorm.io/driver/postgres"} {
		if matches := s.GrepIn(goModFiles, dep); len(matches) > 0 {
			score += evidence.WeightStrong
			tech.Evidence = append(tech.Evidence, evidence.Evidence{
				Type: "dependency", Technology: "PostgreSQL", Source: "go.mod",
				File: matches[0].File.RelPath, Line: matches[0].LineNum,
				Value: dep, Weight: evidence.WeightStrong,
			})
			break
		}
	}

	composeFiles := s.FindByName("docker-compose.yml")
	composeFiles = append(composeFiles, s.FindByName("docker-compose.yaml")...)
	composeFiles = append(composeFiles, s.FindByName("compose.yaml")...)
	composeFiles = append(composeFiles, s.FindByName("compose.yml")...)
	for _, needle := range []string{"image: postgres", "image: \"postgres", "image: 'postgres"} {
		if matches := s.GrepIn(composeFiles, needle); len(matches) > 0 {
			score += evidence.WeightMedium
			tech.Evidence = append(tech.Evidence, evidence.Evidence{
				Type: "infrastructure", Technology: "PostgreSQL", Source: matches[0].File.RelPath,
				File: matches[0].File.RelPath, Line: matches[0].LineNum,
				Value: needle, Weight: evidence.WeightMedium,
			})
			break
		}
	}

	envFiles := s.FindByName(".env.example")
	envFiles = append(envFiles, s.FindByName(".env")...)
	for _, needle := range []string{"postgres://", "POSTGRES_HOST", "POSTGRES_DB"} {
		if matches := s.GrepIn(envFiles, needle); len(matches) > 0 {
			score += evidence.WeightMedium
			tech.Evidence = append(tech.Evidence, evidence.Evidence{
				Type: "config", Technology: "PostgreSQL", Source: matches[0].File.RelPath,
				File: matches[0].File.RelPath, Line: matches[0].LineNum,
				Value: needle, Weight: evidence.WeightMedium,
			})
			break
		}
	}

	if matches := s.Grep("POSTGRES_HOST"); len(matches) > 0 {
		score += evidence.WeightWeak
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "content", Technology: "PostgreSQL", Source: matches[0].File.RelPath,
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "POSTGRES_HOST env var usage", Weight: evidence.WeightWeak,
		})
	}

	tech.Confidence = clamp(score)
	return tech
}

// MySQLDetector detects MySQL / MariaDB.
type MySQLDetector struct{}

func (d *MySQLDetector) Detect(s *scanner.Scanner) *evidence.Technology {
	tech := &evidence.Technology{Name: "MySQL", Category: evidence.TechCategoryDatabase}
	score := 0

	goModFiles := s.FindByName("go.mod")
	for _, dep := range []string{"github.com/go-sql-driver/mysql", "gorm.io/driver/mysql"} {
		if matches := s.GrepIn(goModFiles, dep); len(matches) > 0 {
			score += evidence.WeightStrong
			tech.Evidence = append(tech.Evidence, evidence.Evidence{
				Type: "dependency", Technology: "MySQL", Source: "go.mod",
				File: matches[0].File.RelPath, Line: matches[0].LineNum,
				Value: dep, Weight: evidence.WeightStrong,
			})
			break
		}
	}

	composeFiles := s.FindByName("docker-compose.yml")
	composeFiles = append(composeFiles, s.FindByName("docker-compose.yaml")...)
	composeFiles = append(composeFiles, s.FindByName("compose.yaml")...)
	for _, needle := range []string{"image: mysql", "image: mariadb", "image: \"mysql", "image: \"mariadb"} {
		if matches := s.GrepIn(composeFiles, needle); len(matches) > 0 {
			score += evidence.WeightMedium
			tech.Evidence = append(tech.Evidence, evidence.Evidence{
				Type: "infrastructure", Technology: "MySQL", Source: matches[0].File.RelPath,
				File: matches[0].File.RelPath, Line: matches[0].LineNum,
				Value: needle, Weight: evidence.WeightMedium,
			})
			break
		}
	}

	for _, needle := range []string{"MYSQL_HOST", "MYSQL_DATABASE"} {
		if matches := s.Grep(needle); len(matches) > 0 {
			score += evidence.WeightWeak
			tech.Evidence = append(tech.Evidence, evidence.Evidence{
				Type: "config", Technology: "MySQL", Source: matches[0].File.RelPath,
				File: matches[0].File.RelPath, Line: matches[0].LineNum,
				Value: needle, Weight: evidence.WeightWeak,
			})
			break
		}
	}

	tech.Confidence = clamp(score)
	return tech
}

// MongoDBDetector detects MongoDB.
type MongoDBDetector struct{}

func (d *MongoDBDetector) Detect(s *scanner.Scanner) *evidence.Technology {
	tech := &evidence.Technology{Name: "MongoDB", Category: evidence.TechCategoryDatabase}
	score := 0

	goModFiles := s.FindByName("go.mod")
	if matches := s.GrepIn(goModFiles, "go.mongodb.org/mongo-driver"); len(matches) > 0 {
		score += evidence.WeightStrong
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "dependency", Technology: "MongoDB", Source: "go.mod",
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "go.mongodb.org/mongo-driver", Weight: evidence.WeightStrong,
		})
	}

	composeFiles := s.FindByName("docker-compose.yml")
	composeFiles = append(composeFiles, s.FindByName("docker-compose.yaml")...)
	composeFiles = append(composeFiles, s.FindByName("compose.yaml")...)
	if matches := s.GrepIn(composeFiles, "image: mongo"); len(matches) > 0 {
		score += evidence.WeightMedium
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "infrastructure", Technology: "MongoDB", Source: matches[0].File.RelPath,
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "image: mongo", Weight: evidence.WeightMedium,
		})
	}

	if matches := s.Grep("MONGO_URI"); len(matches) > 0 {
		score += evidence.WeightMedium
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "config", Technology: "MongoDB", Source: matches[0].File.RelPath,
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "MONGO_URI", Weight: evidence.WeightMedium,
		})
	}

	tech.Confidence = clamp(score)
	return tech
}

// RedisDetector detects Redis.
type RedisDetector struct{}

func (d *RedisDetector) Detect(s *scanner.Scanner) *evidence.Technology {
	tech := &evidence.Technology{Name: "Redis", Category: evidence.TechCategoryCache}
	score := 0

	goModFiles := s.FindByName("go.mod")
	for _, dep := range []string{"github.com/redis/go-redis", "github.com/go-redis/redis"} {
		if matches := s.GrepIn(goModFiles, dep); len(matches) > 0 {
			score += evidence.WeightStrong
			tech.Evidence = append(tech.Evidence, evidence.Evidence{
				Type: "dependency", Technology: "Redis", Source: "go.mod",
				File: matches[0].File.RelPath, Line: matches[0].LineNum,
				Value: dep, Weight: evidence.WeightStrong,
			})
			break
		}
	}

	composeFiles := s.FindByName("docker-compose.yml")
	composeFiles = append(composeFiles, s.FindByName("docker-compose.yaml")...)
	composeFiles = append(composeFiles, s.FindByName("compose.yaml")...)
	if matches := s.GrepIn(composeFiles, "image: redis"); len(matches) > 0 {
		score += evidence.WeightMedium
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "infrastructure", Technology: "Redis", Source: matches[0].File.RelPath,
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "image: redis", Weight: evidence.WeightMedium,
		})
	}

	if matches := s.Grep("REDIS_URL"); len(matches) > 0 {
		score += evidence.WeightMedium
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "config", Technology: "Redis", Source: matches[0].File.RelPath,
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "REDIS_URL", Weight: evidence.WeightMedium,
		})
	}

	tech.Confidence = clamp(score)
	return tech
}
