package contracts

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/swarm-deploy/cloud-secrets/internal/metrics"
	"go.uber.org/mock/gomock"
)

func TestMetricsDecorator_CreateSecret(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	provider := NewMockProvider(ctrl)
	request := CreateSecretRequest{Path: "prod/db", Key: "password", Value: []byte("sensitive")}
	wantSecret := Secret{Path: "prod/db"}
	provider.EXPECT().CreateSecret(gomock.Any(), request).Return(wantSecret, nil)

	metricsGroup := metrics.NewGroup(metrics.CreateGroupParams{Namespace: "test"})
	registry := prometheus.NewRegistry()
	require.NoError(t, registry.Register(metricsGroup))
	decorated := WithMetrics(provider, metricsGroup.Provider)

	secret, err := decorated.CreateSecret(context.Background(), request)

	require.NoError(t, err)
	assert.Equal(t, wantSecret, secret)
	metricFamilies, err := registry.Gather()
	require.NoError(t, err)

	var found bool
	for _, family := range metricFamilies {
		if family.GetName() != "test_provider_requests_total" {
			continue
		}
		for _, metric := range family.GetMetric() {
			if len(metric.GetLabel()) == 1 && metric.GetLabel()[0].GetValue() == operationCreateSecret {
				assert.Equal(t, float64(1), metric.GetCounter().GetValue())
				found = true
			}
		}
	}
	assert.True(t, found, "create_secret provider metric was not recorded")
}

func TestMetricsDecoratorPayload(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	provider := NewMockProvider(ctrl)
	group := metrics.NewGroup(metrics.CreateGroupParams{Namespace: "test"})
	registry := prometheus.NewRegistry()
	require.NoError(t, registry.Register(group))
	failure := errors.New("unavailable")
	provider.EXPECT().ListSecrets(gomock.Any()).Return(map[string]Secret{
		"first": {Path: "first", GetPayload: func(ctx context.Context) ([]byte, error) {
			assert.Equal(t, t.Context(), ctx)
			return []byte("synthetic"), nil
		}},
		"second": {Path: "second", GetPayload: func(context.Context) ([]byte, error) {
			return nil, failure
		}},
	}, nil)
	ctx, cancel := context.WithCancel(t.Context())
	secrets, err := WithMetrics(provider, group.Provider).ListSecrets(ctx)
	cancel()
	require.NoError(t, err)
	payload, err := secrets["first"].GetPayload(t.Context())
	require.NoError(t, err)
	assert.Equal(t, []byte("synthetic"), payload)
	_, err = secrets["second"].GetPayload(t.Context())
	require.ErrorIs(t, err, failure)
	data, err := json.Marshal(secrets)
	require.NoError(t, err)
	assert.NotContains(t, string(data), "synthetic")
	assert.NotContains(t, string(data), "GetPayload")
	families, err := registry.Gather()
	require.NoError(t, err)
	counts := map[string]float64{}
	for _, family := range families {
		if family.GetName() == "test_provider_requests_total" {
			for _, metric := range family.GetMetric() {
				counts[metric.GetLabel()[0].GetValue()] = metric.GetCounter().GetValue()
			}
		}
	}
	assert.Equal(t, map[string]float64{operationListSecrets: 1, operationGetSecretPayload: 2}, counts)
}
