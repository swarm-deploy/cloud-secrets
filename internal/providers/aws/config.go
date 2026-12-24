package aws

import (
	"errors"
	"regexp"
	"strings"

	"github.com/swarm-deploy/cloud-secrets/internal/secretname"
)

const maxNameLength = 512

var (
	regionPattern = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)+-[0-9]+$`)
	namePattern   = regexp.MustCompile(`^[A-Za-z0-9/_+=.@-]+$`)
)

// Config selects one AWS region and a folder in Secrets Manager.
type Config struct {
	// Region selects the AWS Secrets Manager endpoint.
	Region string `env:"REGION,required,notEmpty"`
	// SecretPrefix scopes listing and creation, preserving any leading slash.
	SecretPrefix string `env:"SECRET_PREFIX"`
	// SecretOmitPrefix exposes relative paths within SecretPrefix.
	SecretOmitPrefix bool `env:"SECRET_OMIT_PREFIX"`
	// FolderDelimiter is shared with the synchronizer.
	FolderDelimiter secretname.FolderDelimiter
}

// Validate checks the region and folder before loading SDK credentials.
func (c Config) Validate() error {
	if !regionPattern.MatchString(c.Region) {
		return errors.New("AWS_REGION must specify a valid AWS region")
	}
	if c.SecretPrefix == "" && c.SecretOmitPrefix {
		return errors.New("AWS_SECRET_PREFIX is required with AWS_SECRET_OMIT_PREFIX=true")
	}
	if c.SecretPrefix != "" && c.SecretPrefix != "/" && (!namePattern.MatchString(c.SecretPrefix) ||
		len(c.prefix()) >= maxNameLength || !validSegments(strings.TrimSuffix(c.prefix(), "/"))) {
		return errors.New("invalid AWS_SECRET_PREFIX")
	}
	return c.FolderDelimiter.Validate()
}

func (c Config) prefix() string {
	if c.SecretPrefix == "" || strings.HasSuffix(c.SecretPrefix, "/") {
		return c.SecretPrefix
	}
	return c.SecretPrefix + "/"
}

func validSegments(name string) bool {
	for _, segment := range strings.Split(strings.TrimPrefix(name, "/"), "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
	}
	return true
}
