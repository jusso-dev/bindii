// Package config loads, merges, validates and hot reloads the Bindii
// configuration.
//
// Precedence, lowest to highest: built-in defaults, the YAML file,
// BINDII_ environment variables, then CLI flags. Unknown keys are errors at
// every layer.
package config

// Config is the full Bindii configuration. Later features extend it.
type Config struct {
	Server   Server   `yaml:"server"`
	Admin    Admin    `yaml:"admin"`
	Upstream Upstream `yaml:"upstream"`
	Mode     string   `yaml:"mode"`
	Logging  Logging  `yaml:"logging"`
	State    State    `yaml:"state"`
}

// Server holds listener settings.
type Server struct {
	Listen          string   `yaml:"listen"`
	AdminListen     string   `yaml:"admin_listen"`
	ShutdownTimeout Duration `yaml:"shutdown_timeout"`
	TrustedProxies  []string `yaml:"trusted_proxies"`
}

// Admin holds admin listener exposure settings.
type Admin struct {
	// AllowRemote must be true, with TLS configured, before the admin
	// listener may bind to a non-loopback address.
	AllowRemote bool     `yaml:"allow_remote"`
	TLS         AdminTLS `yaml:"tls"`
}

// AdminTLS configures TLS for the admin listener.
type AdminTLS struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

// Enabled reports whether a certificate and key are both configured.
func (t AdminTLS) Enabled() bool { return t.CertFile != "" && t.KeyFile != "" }

// Upstream is the default upstream application.
type Upstream struct {
	URL     string   `yaml:"url"`
	Timeout Duration `yaml:"timeout"`
}

// Logging configures the process logger.
type Logging struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
	File   string `yaml:"file"`
}

// State configures local state storage.
type State struct {
	DataDir     string `yaml:"data_dir"`
	MaxMemoryMB int    `yaml:"max_memory_mb"`
}

// Mode values.
const (
	ModeShadow  = "shadow"
	ModeEnforce = "enforce"
)

// Defaults returns the built-in default configuration.
func Defaults() Config {
	return Config{
		Server: Server{
			Listen:          ":8080",
			AdminListen:     "127.0.0.1:9876",
			ShutdownTimeout: Duration(15e9),
			TrustedProxies:  []string{},
		},
		Upstream: Upstream{
			URL:     "http://127.0.0.1:3000",
			Timeout: Duration(30e9),
		},
		Mode: ModeShadow,
		Logging: Logging{
			Level:  "info",
			Format: "auto",
		},
		State: State{
			DataDir:     "/var/lib/bindii",
			MaxMemoryMB: 256,
		},
	}
}
