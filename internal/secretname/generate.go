package secretname

import (
	"regexp"
	"strings"

	"github.com/google/uuid"
)

const MaxLength = 64

var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// Valid checks a complete Docker Swarm secret name.
func Valid(name string) bool {
	return len(name) <= MaxLength && namePattern.MatchString(name) && strings.TrimRight(name, "._-") == name
}

// ValidPrefix reserves room for a delimiter and at least one field character.
func ValidPrefix(name string) bool {
	return len(name)+2 <= MaxLength && namePattern.MatchString(name)
}

func Generate(
	path string,
	folderDelimiter FolderDelimiter,
	versionID string,
) string {
	name := strings.ReplaceAll(path, "/", string(folderDelimiter)) + "-" + versionID
	if !Valid(name) {
		return uuid.NewString()
	}

	return name
}
