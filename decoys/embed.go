// Package decoys embeds the decoy response templates. Templates look
// plausible but contain no real secrets: every credential-shaped value is
// a per-client canary generated at request time.
package decoys

import "embed"

// Templates holds the response templates, keyed by file name without the
// .tmpl extension.
//
//go:embed *.tmpl
var Templates embed.FS
