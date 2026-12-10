package rules

import "embed"

//go:embed *.yaml
var Builtin embed.FS
