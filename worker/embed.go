// Package worker embeds the AzadNet Cloudflare Worker sources.
package worker

import (
	_ "embed"
	"strings"
)

//go:embed worker.js
var source string

//go:embed core.mjs
var core string

// Render substitutes deploy-time secrets into the worker template.
func Render(pskB64, version string) string {
	s := strings.ReplaceAll(source, "__AZADNET_PSK_B64__", pskB64)
	return strings.ReplaceAll(s, "__AZADNET_VERSION__", version)
}

// Modules returns every ES module the Worker upload needs, keyed by module
// name. The Cloudflare upload requires each imported module to be present.
func Modules(pskB64, version string) map[string]string {
	return map[string]string{
		"worker.js": Render(pskB64, version),
		"core.mjs":  core,
	}
}
