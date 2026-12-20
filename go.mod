module github.com/jusso-dev/bindii

// Go 1.27 is required: identity capture above crypto/tls relies on
// net/http detecting TLS through ConnectionState and HandshakeContext,
// which Go 1.27 introduced (see internal/identity/capture_tls.go).
go 1.27.0

require (
	github.com/expr-lang/expr v1.18.2
	github.com/fsnotify/fsnotify v1.10.1
	github.com/maxmind/mmdbwriter v1.2.0
	github.com/oschwald/maxminddb-golang/v2 v2.10.0
	github.com/spf13/cobra v1.10.2
	go.yaml.in/yaml/v3 v3.0.6
	golang.org/x/crypto v0.62.0
	golang.org/x/net v0.65.0
)

require (
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/spf13/pflag v1.0.9 // indirect
	go4.org/netipx v0.0.0-20231129151722-fdeea329fbba // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
)
