package e2e

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/moby/moby/api/types/swarm"
	"github.com/stretchr/testify/require"
)

func TestAWSGRPCCleanupIdentity(t *testing.T) {
	const account = "123456789012"
	const name = "cloud-secrets-e2e/run/test"
	const scope = "cloud-secrets-e2e/run/"
	const first = "arn:aws:secretsmanager:eu-north-1:123456789012:secret:cloud-secrets-e2e/run/test-aaaaaa"
	const replacement = "arn:aws:secretsmanager:eu-north-1:123456789012:secret:cloud-secrets-e2e/run/test-bbbbbb"
	snapshot := swarm.Secret{ID: "id", Spec: swarm.SecretSpec{Annotations: swarm.Annotations{Labels: map[string]string{"external_path": name, "cloud-secrets.secret.managed": "true", "aws.secretsmanager.account": account, "aws.secretsmanager.region": "eu-north-1", "aws.secretsmanager.partition": "aws", "aws.secretsmanager.scope": scope, "aws.secretsmanager.suffix": "aaaaaa"}}}}
	t.Run("matching identity", func(t *testing.T) {
		state := awsGRPCIdentity{name: name, account: account, region: "eu-north-1", scope: scope}
		require.True(t, state.accept(name, first, []swarm.Secret{snapshot}))
		ids, err := state.ownedIDs([]swarm.Secret{snapshot})
		require.NoError(t, err)
		require.Equal(t, []string{"id"}, ids)
	})
	t.Run("replacement after snapshot permanently blocks cleanup", func(t *testing.T) {
		state := awsGRPCIdentity{name: name, account: account, region: "eu-north-1", scope: scope}
		require.False(t, state.accept(name, replacement, []swarm.Secret{snapshot}))
		require.False(t, state.accept(name, first, []swarm.Secret{snapshot}), "conflict must remain locked")
		_, err := state.ownedIDs([]swarm.Secret{snapshot})
		require.Error(t, err)
	})
	t.Run("pinned ARN cannot change", func(t *testing.T) {
		state := awsGRPCIdentity{name: name, account: account, region: "eu-north-1", scope: scope}
		require.True(t, state.accept(name, first, nil))
		require.False(t, state.accept(name, replacement, nil))
		_, err := state.ownedIDs(nil)
		require.Error(t, err)
	})
	t.Run("mismatched snapshot after pin blocks all cleanup", func(t *testing.T) {
		state := awsGRPCIdentity{name: name, account: account, region: "eu-north-1", scope: scope}
		require.True(t, state.accept(name, replacement, nil))
		_, err := state.ownedIDs([]swarm.Secret{snapshot})
		require.Error(t, err)
		_, err = state.ownedIDs(nil)
		require.Error(t, err)
	})
}

func TestAWSARNLedgerWriteFailureReturns(t *testing.T) {
	t.Setenv("CS_AWS_E2E_ARN_LEDGER", filepath.Join(t.TempDir(), "missing", "ledger"))
	cleanupCalled := false
	err := awsRecordAndCleanup("synthetic-identifier", false, func() { cleanupCalled = true })
	require.Error(t, err)
	require.True(t, cleanupCalled, "confirmed cleanup must run despite ledger failure")
	require.NoError(t, os.MkdirAll(filepath.Dir(os.Getenv("CS_AWS_E2E_ARN_LEDGER")), 0700))
}
