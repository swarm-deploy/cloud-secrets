package sync

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/contracts"
	"github.com/swarm-deploy/cloud-secrets/internal/secretname"
)

func TestSynchronizer_updatedSecretVersion_PreservesDescription(t *testing.T) {
	t.Parallel()

	secret := contracts.Secret{
		Path:        "prod/db/password",
		VersionID:   "version-2",
		Description: "Database password",
	}

	s := &Synchronizer{
		folderDelimiter: secretname.FolderDelimiter('-'),
	}

	got := s.updatedSecretVersion(secret, []byte("payload"))

	assert.Equal(t, "prod-db-password-version-2", got.Path)
	assert.Equal(t, "version-2", got.ExternalID)
	assert.Equal(t, "Database password", got.Description)
	assert.Equal(t, []byte("payload"), got.Value)
}
