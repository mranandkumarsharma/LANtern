// Package web holds the dashboard files, compiled into the binary.
package web

import "embed"

//go:embed index.html app.js styles.css chart.min.js favicon.svg
var Files embed.FS
