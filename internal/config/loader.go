package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/adrg/xdg"
	"github.com/drone/envsubst/v2"
	"gopkg.in/yaml.v3"
)

// DefaultConfig returns a Config with sensible defaults.
func DefaultConfig() *Config {
	return &Config{
		Server: &ServerConfig{
			DevMode:        false,
			LogLevel:       "INFO",
			DataDir:        "./data",
			HttpPort:       80,
			TrustedProxies: []string{},
			DnsPort:        0,
			DotPort:        853,
			DoqPort:        853,
			ProxyProtocol: &ProxyProtocolConfig{
				Enabled:        false,
				TrustedProxies: []string{},
			},
			LetsEncrypt: &LetsEncryptConfig{
				Enabled:            false,
				Email:              "",
				CloudflareApiToken: "",
				AllowedHosts:       []string{},
			},
			RateLimit: &RateLimitConfig{
				Enabled:            true,
				RequestsPerSecond:  50,
				Burst:              100,
				BanDuration:        1 * time.Hour,
				NXDOMAINWindow:     1 * time.Minute,
				NXDOMAINMinQueries: 20,
				NXDOMAINThreshold:  0.8,
				MaxTrackedIPs:      100_000,
				ReapInterval:       1 * time.Minute,
				IdleTTL:            10 * time.Minute,
			},
		},
		DNS: &DNSConfig{
			Upstreams: []string{
				"8.8.8.8", // Google DNS
				"8.8.4.4",
				"1.1.1.1", // Cloudflare DNS
				"1.0.0.1",
				"9.9.9.11", // Quad9 DNSSEC
				"149.112.112.11",
			},
			ECS: &ECSConfig{
				Enabled: false,
			},
			Cache: &CacheConfig{
				MaxSize:      1_000_000,
				TtlFloor:     3600 * time.Second,
				CronSchedule: "0 3 * * *",
			},
			NoiseFilter: &NoiseFilter{
				URL:          "https://raw.githubusercontent.com/rm-hull/dot-block/refs/heads/main/data/noise-filter.csv",
				CronSchedule: "@every 19h",
			},
			Timeouts: &TimeoutsConfig{
				Read:  300 * time.Millisecond,
				Write: 100 * time.Millisecond,
				Dial:  300 * time.Millisecond,
			},
		},
		Blocklist: &BlocklistConfig{
			Sources: []BlocklistSource{
				{
					Name:         "cebeerre-nrd",
					URL:          "https://raw.githubusercontent.com/Cebeerre/dnsblocklists/refs/heads/main/NRD/nrd7_asterisk.txt",
					CronSchedule: "@every 23h",
					Enabled:      true,
				},
				{
					Name:         "dot-block",
					Title:        "dot-block blocklist",
					Description:  "internally curated blocklist, maintained at github.com/rm-hull/dot-block",
					URL:          "https://raw.githubusercontent.com/rm-hull/dot-block/refs/heads/main/data/blocklist.txt",
					CronSchedule: "@every 4h",
					Enabled:      true,
				},
				{
					Name:         "yeti-dabble",
					URL:          "https://raw.githubusercontent.com/rm-hull/yeti-dabble/refs/heads/main/blocklist.txt",
					CronSchedule: "@every 7h",
					Enabled:      true,
				},
				{
					Name:         "adaway",
					Title:        "AdAway default blocklist",
					Description:  "Blocking mobile ad providers and some analytics providers",
					URL:          "https://adaway.org/hosts.txt",
					CronSchedule: "@every 336h",
					Enabled:      true,
				},
				{
					Name:         "firebog",
					Title:        "Firebog blocklists",
					Description:  "AdguardDNS, parsed and mirrored by https://firebog.net",
					URL:          "https://v.firebog.net/hosts/AdguardDNS.txt",
					CronSchedule: "@every 17h",
					Enabled:      true,
				},
				{
					Name:         "yoyo",
					Title:        "Yoyo blocklist",
					Description:  "Blocklist for use with hosts files to block ads, trackers, and other nasty things. For more information about this list, see: https://pgl.yoyo.org/adservers/",
					URL:          "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext",
					CronSchedule: "@every 5h",
					Enabled:      true,
				},
				{
					Name:         "phishing-army",
					Title:        "Phishing Army blocklist",
					Description:  "Blocking known phishing domains: this is the extended version, also contains domains without subdomains.",
					URL:          "https://phishing.army/download/phishing_army_blocklist_extended.txt",
					CronSchedule: "@every 7h",
					Enabled:      true,
				},
				{
					Name:         "steven-black",
					Title:        "Steven Black's ad-hoc list",
					Description:  "Consolidates several reputable hosts files, and merges them into a unified hosts file with duplicates removed.",
					URL:          "https://raw.githubusercontent.com/StevenBlack/hosts/master/data/StevenBlack/hosts",
					CronSchedule: "@every 6h",
					Enabled:      true,
				},
				{
					Name:         "dan-pollock",
					Title:        "Dan Pollock – someonewhocares",
					Description:  "how to make the internet not suck (as much)",
					URL:          "https://someonewhocares.org/hosts/zero/hosts",
					CronSchedule: "@every 8h",
					Enabled:      true,
				},
				{
					Name:         "url-haus",
					Title:        "URLHaus",
					Description:  "A project from abuse.ch with the goal of sharing malicious URLs.",
					URL:          "https://urlhaus.abuse.ch/downloads/hostfile/",
					CronSchedule: "@every 10h",
					Enabled:      false, // Reporting 410 "Gone"
				},
				{
					Name:         "open-phish",
					Title:        "Open Phish",
					Description:  "Community Phishing Feed.",
					URL:          "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt",
					CronSchedule: "@every 10h",
					Enabled:      true,
				},
				{
					Name:         "doh-bryantdl7",
					Title:        "DNS HTTPS Blocklist W/ 100% pihole compatibility and 90% unbound OPNSENSE",
					Description:  "Prevent program and malware to bypass DNS filter by using popular DoH services. This list has been created for security purpose ONLY. DoH by concept is a great idea, but is already being abused. To be more efficient, you should also consider blocking DoH providers IP adresses. Did I miss a domain? Let me know! https://github.com/Bryantdl7/pihole-blocklists/issues",
					URL:          "https://raw.githubusercontent.com/Bryantdl7/pihole-blocklists/main/dns-https-block.txt",
					CronSchedule: "@every 19h",
					Enabled:      true,
				},
				{
					Name:         "doh-dibdot",
					Title:        "Dirk Brenken's DoH Blocklist",
					Description:  "This repo contains the domain names and the IPv4/IPv6 addresses of public DoH server. The main domain list doh-domains_overall.txt is manually updated on a regular basis (usually once a month). All other output files in this repo are derived from that file and generated automatically with the help of the script doh-lookup.sh",
					URL:          "https://raw.githubusercontent.com/dibdot/DoH-IP-blocklists/refs/heads/master/doh-domains_overall.txt",
					CronSchedule: "@every 97h",
					Enabled:      true,
				},
				{
					Name:         "hagezi-pro.plus",
					URL:          "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro.plus-onlydomains.txt",
					CronSchedule: "@every 19h",
					Enabled:      true,
				},
			},
			Unicode: &UnicodeConfig{
				Enabled: true,
			},
			Entropy: &EntropyConfig{
				Enabled:        false,
				MinLabelLength: 8,
				HexThreshold:   3.8,
				AlnumThreshold: 4.2,
				Suffixes: []string{
					".cloudfront.net",
					".herokuapp.com",
					".azureedge.net",
					".github.io",
					".s3.amazonaws.com",
					".storage.googleapis.com",
					".googleusercontent.com",
					".blob.core.windows.net",
				},
			},
		},
		Geoblock: &GeoblockConfig{
			Ipinfo: &IpinfoConfig{
				Enabled:      true,
				CronSchedule: "5 7 4 * *",
			},
		},
		Telemetry: &TelemetryConfig{
			SentryDsn:         "",
			MetricsAuth:       "",
			OtelEndpoint:      "",
			OtelSamplingRatio: 0.01,
			TopK: &TopKConfig{
				NumDomains: 100,
				NumBlocked: 100,
				NumClients: 100,
			},
		},
	}
}

// Load loads configuration from a YAML file with environment variable substitution.
// Precedence: Defaults < config.yaml (with envsubst) < Environment Variables < CLI Flags
func Load(configPath string) (*Config, error) {
	cfg := DefaultConfig()

	if configPath == "" {
		// Search for config.yaml in default locations
		configPath = findConfigFile()
	}

	if configPath != "" {
		if err := loadFromFile(configPath, cfg); err != nil {
			return nil, fmt.Errorf("failed to load config from %s: %w", configPath, err)
		}
	}

	// Environment variables are applied via ApplyEnvOverrides
	// CLI flags will be applied in main.go after this

	return cfg, nil
}

func loadFromFile(path string, cfg *Config) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}

	// Substitute environment variables
	substituted, err := envsubst.EvalEnv(string(data))
	if err != nil {
		return fmt.Errorf("envsubst failed: %w", err)
	}

	return yaml.Unmarshal([]byte(substituted), cfg)
}

func findConfigFile() string {
	var candidates []string

	// Current directory
	candidates = append(candidates, "config.yaml", "config.yml")

	// XDG config directories
	for _, dir := range xdg.ConfigDirs {
		candidates = append(candidates, filepath.Join(dir, "dot-block", "config.yaml"))
		candidates = append(candidates, filepath.Join(dir, "dot-block", "config.yml"))
	}

	// Also check XDG_CONFIG_HOME if set
	if xdg.ConfigHome != "" {
		candidates = append(candidates, filepath.Join(xdg.ConfigHome, "dot-block", "config.yaml"))
		candidates = append(candidates, filepath.Join(xdg.ConfigHome, "dot-block", "config.yml"))
	}

	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

// ApplyEnvOverrides applies environment variable overrides to the config.
// This mirrors the Cobra flag env var bindings.
func ApplyEnvOverrides(cfg *Config) {
	if v := os.Getenv("DEV_MODE"); v != "" {
		cfg.Server.DevMode = v == "true"
	}
	if v := os.Getenv("LOG_LEVEL"); v != "" {
		cfg.Server.LogLevel = LogLevel(strings.ToUpper(v))
	}
	if v := os.Getenv("DATA_DIR"); v != "" {
		cfg.Server.DataDir = v
	}
	if v := os.Getenv("HTTP_PORT"); v != "" {
		if port, err := strconv.Atoi(v); err == nil {
			cfg.Server.HttpPort = port
		}
	}
	if v := os.Getenv("DNS_PORT"); v != "" {
		if port, err := strconv.Atoi(v); err == nil {
			cfg.Server.DnsPort = port
		}
	}
	if v := os.Getenv("DOT_PORT"); v != "" {
		if port, err := strconv.Atoi(v); err == nil {
			cfg.Server.DotPort = port
		}
	}
	if v := os.Getenv("REQUIRE_PROXY_PROTOCOL"); v != "" {
		if cfg.Server.ProxyProtocol == nil {
			cfg.Server.ProxyProtocol = &ProxyProtocolConfig{}
		}
		cfg.Server.ProxyProtocol.Enabled = v == "true"
	}
	if v := os.Getenv("METRICS_AUTH"); v != "" {
		cfg.Telemetry.MetricsAuth = v
	}
	if v := os.Getenv("ENABLE_ECS"); v != "" {
		if cfg.DNS.ECS == nil {
			cfg.DNS.ECS = &ECSConfig{}
		}
		cfg.DNS.ECS.Enabled = v == "true"
	}
	if v := os.Getenv("DISABLE_IPINFO"); v != "" {
		if cfg.Geoblock.Ipinfo == nil {
			cfg.Geoblock.Ipinfo = &IpinfoConfig{}
		}
		cfg.Geoblock.Ipinfo.Enabled = v != "true"
	}
	if v := os.Getenv("ACME_EMAIL"); v != "" {
		if cfg.Server.LetsEncrypt == nil {
			cfg.Server.LetsEncrypt = &LetsEncryptConfig{}
		}
		cfg.Server.LetsEncrypt.Email = v
	}
	if v := os.Getenv("CLOUDFLARE_API_TOKEN"); v != "" {
		if cfg.Server.LetsEncrypt == nil {
			cfg.Server.LetsEncrypt = &LetsEncryptConfig{}
		}
		cfg.Server.LetsEncrypt.CloudflareApiToken = v
	}
	if v := os.Getenv("IPINFO_TOKEN"); v != "" {
		if cfg.Geoblock.Ipinfo == nil {
			cfg.Geoblock.Ipinfo = &IpinfoConfig{}
		}
		cfg.Geoblock.Ipinfo.Token = v
	}
	if v := os.Getenv("SENTRY_DSN"); v != "" {
		cfg.Telemetry.SentryDsn = v
	}
	if v := os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"); v != "" {
		cfg.Telemetry.OtelEndpoint = v
	}
	if v := os.Getenv("OTEL_SAMPLING_RATIO"); v != "" {
		if ratio, err := strconv.ParseFloat(v, 64); err == nil {
			cfg.Telemetry.OtelSamplingRatio = ratio
		}
	}
	// Upstreams, blocklists, etc. are handled via flags in main.go
}
