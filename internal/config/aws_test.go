package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/swarm-deploy/cloud-secrets/internal/secretname"
)

func TestLoadAWS(t *testing.T) {
	for _, tt := range []struct {
		name, region, prefix, omit string
		wantError                  bool
	}{
		{"scoped", "eu-central-1", "/production/", "true", false},
		{"region required", "", "production/", "true", true},
		{"invalid region", "bad region", "production/", "true", true},
		{"invalid prefix", "eu-central-1", "production/../", "false", true},
		{"missing prefix", "eu-central-1", "", "true", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("CS_PROVIDER", "aws")
			t.Setenv("AWS_REGION", tt.region)
			t.Setenv("AWS_SECRET_PREFIX", tt.prefix)
			t.Setenv("AWS_SECRET_OMIT_PREFIX", tt.omit)
			t.Setenv("CS_SECRET_NAME_FOLDER_DELIMITER", "_")
			cfg, err := Load()
			if tt.wantError {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, ProviderNameAWS, cfg.CloudSecrets.Provider)
			assert.Equal(t, tt.prefix, cfg.AWS.SecretPrefix)
			assert.Equal(t, tt.region, cfg.AWS.Region)
			assert.True(t, cfg.AWS.SecretOmitPrefix)
			assert.Equal(t, secretname.FolderDelimiter(secretname.FolderDelimiterUnderscore), cfg.AWS.FolderDelimiter)
			assert.False(t, cfg.CloudSecrets.CleanupOrphanedSecrets)
		})
	}
}
