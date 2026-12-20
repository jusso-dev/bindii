// Package scenarios embeds the bundled starter scenarios.
package scenarios

import "embed"

// Bundled holds the starter ruleset under bindii/.
//
//go:embed bindii/*.yaml
var Bundled embed.FS
