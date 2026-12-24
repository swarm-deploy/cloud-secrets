package aws

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/contracts"
	"github.com/swarm-deploy/cloud-secrets/internal/secretname"
	"go.uber.org/mock/gomock"
)

const (
	testVersion = "01234567890123456789012345678901"
	testName    = "production/postgres"
	testAccount = "123456789012"
	testRegion  = "eu-central-1"
)

func testEntry(name, tag string) types.SecretListEntry {
	entry := types.SecretListEntry{
		ARN:  sdk.String("arn:aws:secretsmanager:" + testRegion + ":" + testAccount + ":secret:" + name + "-abcdef"),
		Name: sdk.String(name), Description: sdk.String("description"),
		SecretVersionsToStages: map[string][]string{testVersion: {current}},
	}
	if tag != "" {
		entry.Tags = []types.Tag{{Key: sdk.String(extractTag), Value: sdk.String(tag)}}
	}
	return entry
}

func testGet(entry types.SecretListEntry, value string) *secretsmanager.GetSecretValueOutput {
	return &secretsmanager.GetSecretValueOutput{
		Name: entry.Name, ARN: entry.ARN, VersionId: sdk.String(testVersion),
		VersionStages: []string{current}, SecretString: sdk.String(value),
	}
}

func testDescribe(entry types.SecretListEntry) *secretsmanager.DescribeSecretOutput {
	return &secretsmanager.DescribeSecretOutput{
		Name: entry.Name, ARN: entry.ARN, Description: entry.Description,
		VersionIdsToStages: entry.SecretVersionsToStages, Tags: entry.Tags, DeletedDate: entry.DeletedDate,
	}
}

func testProvider(t *testing.T, now func() time.Time) (*Provider, *MockClient, *MockIdentityClient) {
	t.Helper()
	ctrl := gomock.NewController(t)
	client := NewMockClient(ctrl)
	identity := NewMockIdentityClient(ctrl)
	cfg := Config{Region: testRegion, SecretPrefix: "production/", SecretOmitPrefix: true, FolderDelimiter: secretname.FolderDelimiterDash}
	return newProviderWithClient(cfg, client, identity, now), client, identity
}

func TestCreateAndListPaths(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, prefix, path, full, docker string
		omit                             bool
		value                            []byte
	}{
		{"relative", "production/", "db/password", "production/db/password", "db_password", true, []byte("hello\n")},
		{"full", "production", "production/db", "production/db", "production_db", false, []byte{0xff, 0}},
		{"leading slash", "/production/", "/production/db", "/production/db", "production_db", false, []byte("hello")},
		{"omit root slash", "/", "db", "/db", "db", true, []byte("hello")},
		{"omit leading slash", "/production/", "db", "/production/db", "db", true, []byte("hello")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			provider, client, _ := testProvider(t, time.Now)
			provider.cfg.SecretPrefix, provider.cfg.SecretOmitPrefix = tt.prefix, tt.omit
			provider.cfg.FolderDelimiter = secretname.FolderDelimiterUnderscore
			entry := testEntry(tt.full, "")
			input := &secretsmanager.CreateSecretInput{Name: entry.Name, Description: entry.Description}
			if tt.name == "full" {
				input.SecretBinary = tt.value
			} else {
				input.SecretString = sdk.String(string(tt.value))
			}
			client.EXPECT().CreateSecret(gomock.Any(), input).Return(&secretsmanager.CreateSecretOutput{
				ARN: entry.ARN, Name: entry.Name, VersionId: sdk.String(testVersion),
			}, nil)
			created, err := provider.CreateSecret(t.Context(), contracts.CreateSecretRequest{
				Path: tt.path, Description: *entry.Description, Value: tt.value,
			})
			require.NoError(t, err)
			assert.Equal(t, tt.path, created.Path)
			assert.Nil(t, created.GetPayload)
			inputList := &secretsmanager.ListSecretsInput{Filters: []types.Filter{{
				Key: types.FilterNameStringTypeName, Values: []string{provider.cfg.prefix()},
			}}}
			client.EXPECT().ListSecrets(gomock.Any(), inputList).Return(&secretsmanager.ListSecretsOutput{
				SecretList: []types.SecretListEntry{testEntry("production-other/db", ""), entry},
			}, nil)
			listCtx, cancel := context.WithCancel(t.Context())
			list, err := provider.ListSecrets(listCtx)
			cancel()
			require.NoError(t, err)
			require.Len(t, list, 1)
			secret := list[tt.path]
			assert.Equal(t, tt.full, secret.FullPath)
			assert.Equal(t, *entry.Description, secret.Description)
			name, err := provider.cfg.dockerName(secret.LogicalPath())
			require.NoError(t, err)
			assert.Equal(t, tt.docker, name)
			out := testGet(entry, string(tt.value))
			if input.SecretBinary != nil {
				out.SecretString, out.SecretBinary = nil, tt.value
			}
			client.EXPECT().GetSecretValue(t.Context(), gomock.Any()).Return(out, nil)
			value, err := secret.GetPayload(t.Context())
			require.NoError(t, err)
			require.True(t, bytes.Equal(tt.value, value))
			assert.Empty(t, provider.pending)
		})
	}
}

func TestInvalidCreate(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		req  contracts.CreateSecretRequest
	}{
		{"key", contracts.CreateSecretRequest{Path: "db", Key: "key", Value: []byte("x")}},
		{"empty payload", contracts.CreateSecretRequest{Path: "db"}},
		{"payload too large", contracts.CreateSecretRequest{Path: "db", Value: make([]byte, maxValueLength+1)}},
		{"description", contracts.CreateSecretRequest{Path: "db", Description: strings.Repeat("x", maxDescriptionLength+1), Value: []byte("x")}},
		{"full path", contracts.CreateSecretRequest{Path: "production/db", Value: []byte("x")}},
		{"leading slash", contracts.CreateSecretRequest{Path: "/db", Value: []byte("x")}},
		{"traversal", contracts.CreateSecretRequest{Path: "../db", Value: []byte("x")}},
		{"invalid docker name", contracts.CreateSecretRequest{Path: "db@2", Value: []byte("x")}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p, _, _ := testProvider(t, time.Now)
			_, err := p.CreateSecret(t.Context(), tt.req)
			require.ErrorIs(t, err, contracts.ErrInvalidCreateRequest)
		})
	}
}

func TestAWSCreateError(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ err, want error }{
		{&types.ResourceExistsException{}, contracts.ErrSecretAlreadyExists},
		{&types.InvalidRequestException{}, contracts.ErrCreateConflict},
		{&types.InvalidParameterException{}, contracts.ErrInvalidCreateRequest},
		{context.DeadlineExceeded, context.DeadlineExceeded},
	} {
		require.ErrorIs(t, createError(tt.err), tt.want)
	}
	err := createError(errors.New("synthetic private data"))
	assert.NotContains(t, err.Error(), "synthetic private data")
}

func TestInvalidAWSListing(t *testing.T) {
	t.Parallel()
	absent := testEntry(testName, "")
	absent.SecretVersionsToStages[testVersion] = []string{"AWSPENDING"}
	ambiguous := testEntry(testName, "")
	ambiguous.SecretVersionsToStages[strings.Repeat("x", 32)] = []string{current}
	for _, tt := range []struct {
		name    string
		entries []types.SecretListEntry
	}{
		{"missing current", []types.SecretListEntry{absent}},
		{"two current", []types.SecretListEntry{ambiguous}},
		{"duplicate", []types.SecretListEntry{testEntry(testName, ""), testEntry(testName, "")}},
		{"field collides with ordinary", []types.SecretListEntry{testEntry(testName, "password"), testEntry(testName+"-password", "")}},
		{"delimiter collision", []types.SecretListEntry{testEntry(testName+"/db", ""), testEntry(testName+"-db", "")}},
		{"case collision", []types.SecretListEntry{testEntry(testName, ""), testEntry("production/Postgres", "")}},
		{"invalid tag", []types.SecretListEntry{testEntry(testName, "a a")}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p, client, _ := testProvider(t, time.Now)
			client.EXPECT().ListSecrets(gomock.Any(), gomock.Any()).Return(&secretsmanager.ListSecretsOutput{SecretList: tt.entries}, nil)
			result, err := p.ListSecrets(t.Context())
			require.Error(t, err)
			assert.Nil(t, result)
		})
	}
}

func TestGetRejectsInconsistentVersion(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		change func(*secretsmanager.GetSecretValueOutput)
	}{
		{"version", func(out *secretsmanager.GetSecretValueOutput) { out.VersionId = sdk.String(strings.Repeat("x", 32)) }},
		{"stage", func(out *secretsmanager.GetSecretValueOutput) { out.VersionStages = []string{"AWSPENDING"} }},
		{"arn", func(out *secretsmanager.GetSecretValueOutput) { out.ARN = sdk.String("other") }},
		{"both payloads", func(out *secretsmanager.GetSecretValueOutput) { out.SecretBinary = []byte("bytes") }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p, client, _ := testProvider(t, time.Now)
			entry := testEntry(testName, "")
			out := testGet(entry, "synthetic private data")
			tt.change(out)
			client.EXPECT().ListSecrets(gomock.Any(), gomock.Any()).Return(&secretsmanager.ListSecretsOutput{SecretList: []types.SecretListEntry{entry}}, nil)
			client.EXPECT().GetSecretValue(gomock.Any(), gomock.Any()).Return(out, nil)
			list, err := p.ListSecrets(t.Context())
			require.NoError(t, err)
			value, err := list["postgres"].GetPayload(t.Context())
			require.Error(t, err)
			assert.Nil(t, value)
			assert.NotContains(t, err.Error(), "synthetic private data")
			raw, err := json.Marshal(list)
			require.NoError(t, err)
			assert.NotContains(t, string(raw), "GetPayload")
			assert.NotContains(t, string(raw), *entry.ARN)
		})
	}
}
