package aws

import (
	"errors"
	"regexp"
	"strings"

	"github.com/swarm-deploy/cloud-secrets/internal/secretname"
)

var dockerNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

func (c Config) logicalName(name string) string {
	if c.SecretOmitPrefix {
		name = strings.TrimPrefix(name, c.prefix())
	}
	return strings.TrimPrefix(name, "/")
}

func (c Config) createName(path string) (string, error) {
	name := path
	if c.SecretOmitPrefix {
		if strings.HasPrefix(path, "/") {
			return "", errors.New("expected a relative AWS secret path")
		}
		name = c.prefix() + path
	}
	if !strings.HasPrefix(name, c.prefix()) || len(name) > maxNameLength ||
		!namePattern.MatchString(name) || !validSegments(name) {
		return "", errors.New("invalid AWS secret path for configured prefix")
	}
	if !validDockerName(c.dockerName(c.logicalName(name))) {
		return "", errors.New("AWS secret path cannot be represented as a Docker secret name")
	}
	return name, nil
}

func (c Config) dockerName(path string) string {
	return strings.ReplaceAll(path, "/", string(c.FolderDelimiter))
}

func validDockerName(name string) bool {
	return len(name) <= secretname.MaxLength && dockerNamePattern.MatchString(name) &&
		strings.TrimRight(name, "._-") == name
}

// A field suffix can follow a separator. Reserve space for the delimiter and at least one key character.
func validDockerPrefix(name string) bool {
	return len(name)+2 <= secretname.MaxLength && dockerNamePattern.MatchString(name)
}

func (c Config) fieldPath(path, field string) string {
	if field == "" {
		return path
	}
	return path + string(c.FolderDelimiter) + field
}
