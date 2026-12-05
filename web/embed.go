// Package web embeds the AzadNet UI assets.
package web

import "embed"

//go:embed index.html styles.css app.js i18n.js
var Files embed.FS
