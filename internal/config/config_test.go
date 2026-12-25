package config

import (
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestConfig_AllowListYAML(t *testing.T) {
	var cfg Config
	require.NoError(t, yaml.Unmarshal([]byte(`
allowlist:
  - example.com
`), &cfg))
	assert.Equal(t, []string{"example.com"}, cfg.AllowList)
}

func TestConfig_DoQPortYAML(t *testing.T) {
	var cfg Config
	require.NoError(t, yaml.Unmarshal([]byte(`
server:
  doq_port: 8853
`), &cfg))

	assert.Equal(t, 8853, cfg.Server.DoqPort)
}

func TestDefaultConfig_DoQUsesStandardPort(t *testing.T) {
	cfg := DefaultConfig()
	assert.Equal(t, 853, cfg.Server.DoqPort)
}

func TestStructToMap_Redacted(t *testing.T) {
	t.Run("redacts non-zero redacted field", func(t *testing.T) {
		cfg := &Config{
			Telemetry: &TelemetryConfig{
				MetricsAuth: "user:secretpass",
			},
		}

		val := structToMap(cfg)
		m, ok := val.(map[string]any)
		assert.True(t, ok)

		telemetryMap, ok := m["telemetry"].(map[string]any)
		assert.True(t, ok)

		assert.Equal(t, "********", telemetryMap["metrics_auth"])
	})

	t.Run("does not include zero value redacted field with omitempty", func(t *testing.T) {
		cfg := &Config{
			Telemetry: &TelemetryConfig{
				MetricsAuth: "",
			},
		}

		val := structToMap(cfg)
		m, ok := val.(map[string]any)
		assert.True(t, ok)

		telemetryMap, ok := m["telemetry"].(map[string]any)
		assert.True(t, ok)

		_, exists := telemetryMap["metrics_auth"]
		assert.False(t, exists, "metrics_auth should be omitted when empty (omitempty)")
	})

	t.Run("handles time.Duration formatting", func(t *testing.T) {
		cfg := &Config{
			DNS: &DNSConfig{
				Timeouts: &TimeoutsConfig{
					Read: 5 * time.Second,
				},
			},
		}

		val := structToMap(cfg)
		m, ok := val.(map[string]any)
		assert.True(t, ok)

		dnsMap, ok := m["dns"].(map[string]any)
		assert.True(t, ok)

		timeoutsMap, ok := dnsMap["timeouts"].(map[string]any)
		assert.True(t, ok)

		assert.Equal(t, "5s", timeoutsMap["read"])
	})

	t.Run("LogValue implements slog.LogValuer", func(t *testing.T) {
		cfg := &Config{
			Telemetry: &TelemetryConfig{
				MetricsAuth: "admin:password",
			},
		}

		slogVal := cfg.LogValue()
		assert.Equal(t, slog.KindAny, slogVal.Kind())
	})

	t.Run("boolean fields are always included even when false", func(t *testing.T) {
		cfg := &Config{
			Server: &ServerConfig{
				DevMode: false,
				LetsEncrypt: &LetsEncryptConfig{
					Enabled: false,
				},
			},
		}

		val := structToMap(cfg)
		m, ok := val.(map[string]any)
		assert.True(t, ok)

		serverMap, ok := m["server"].(map[string]any)
		assert.True(t, ok)

		// dev_mode should be present even though it's false
		devMode, exists := serverMap["dev_mode"]
		assert.True(t, exists, "dev_mode should be included even when false")
		assert.Equal(t, false, devMode)

		// lets_encrypt.enabled should be present even though it's false
		letsEncrypt, ok := serverMap["lets_encrypt"].(map[string]any)
		assert.True(t, ok)
		enabled, exists := letsEncrypt["enabled"]
		assert.True(t, exists, "lets_encrypt.enabled should be included even when false")
		assert.Equal(t, false, enabled)
	})
}
