package aws

import (
	"errors"
	"regexp"
	"strings"

	"github.com/swarm-deploy/cloud-secrets/internal/secretname"
)

var dockerName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)

func (c Config) logicalName(name string) (string, error) {
	prefix := c.prefix()
	if !strings.HasPrefix(name, prefix) || len(name) == len(prefix) || len(name) > maxNameLength ||
		!namePattern.MatchString(name) || !validSegments(name) {
		return "", errors.New("invalid or out-of-scope AWS secret name")
	}
	if c.SecretOmitPrefix {
		name = strings.TrimPrefix(name, prefix)
	}
	return name, nil
}

func (c Config) createName(path string) (string, error) {
	name := path
	if c.SecretOmitPrefix {
		if strings.HasPrefix(path, "/") {
			return "", errors.New("expected a relative AWS secret path")
		}
		if relative := strings.TrimPrefix(c.prefix(), "/"); relative != "" && strings.HasPrefix(path, relative) {
			return "", errors.New("expected a path without the AWS secret prefix")
		}
		name = c.prefix() + path
	}
	logical, err := c.logicalName(name)
	if err != nil || logical != path {
		return "", errors.New("invalid AWS secret path for configured prefix")
	}
	if _, err = c.dockerName(path); err != nil {
		return "", err
	}
	return name, nil
}

func (c Config) dockerName(path string) (string, error) {
	name := strings.ReplaceAll(strings.TrimPrefix(path, "/"), "/", string(c.FolderDelimiter))
	if len(name) > secretname.MaxLength || !dockerName.MatchString(name) {
		return "", errors.New("AWS secret path cannot be represented as a Docker secret name")
	}
	return name, nil
}

func (c Config) fieldPath(path, field string) string {
	if field == "" {
		return path
	}
	return path + string(c.FolderDelimiter) + field
}
