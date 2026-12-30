package main

import (
	"fmt"
	"strings"
)

// splitTarget parses "<provider>/<region>"; ok is false when there is no "/".
func splitTarget(s string) (provider, region string, ok bool) {
	p, r, ok := strings.Cut(strings.TrimSpace(s), "/")
	if !ok {
		return "", "", false
	}
	return strings.TrimSpace(p), strings.TrimSpace(r), true
}

// resolveTarget merges config and flag values into a concrete provider and
// region. Either field (config or flag) may hold a combined "<provider>/<region>"
// spec: flags win over config, and a spec in the region field wins over the
// provider field. "optimal" and "list" are kept as regions.
func resolveTarget(cfg appConfig, providerFlag, regionFlag string) (provider, region string, err error) {
	prov, reg := cfg.Provider, cfg.Region
	if p, r, ok := splitTarget(prov); ok {
		prov = p
		if reg == "" || reg == "optimal" {
			reg = r
		}
	}
	if p, r, ok := splitTarget(reg); ok {
		prov, reg = p, r
	}
	if providerFlag != "" {
		if p, r, ok := splitTarget(providerFlag); ok {
			prov, reg = p, r // a flag spec overrides the config region too
		} else {
			prov = providerFlag
		}
	}
	if regionFlag != "" {
		if p, r, ok := splitTarget(regionFlag); ok {
			prov, reg = p, r
		} else {
			reg = regionFlag
		}
	}
	prov, reg = strings.TrimSpace(prov), strings.TrimSpace(reg)
	if prov == "" {
		return "", "", fmt.Errorf("empty provider (use <provider>/<region>)")
	}
	if reg == "" {
		reg = "optimal"
	}
	if !knownProvider(prov) {
		return "", "", fmt.Errorf("unknown provider %q (options: auto, %s)", prov, strings.Join(providerOrder, ", "))
	}
	return prov, reg, nil
}

const autoProvider = "auto"

func knownProvider(name string) bool {
	if name == autoProvider {
		return true
	}
	for _, p := range providerOrder {
		if p == name {
			return true
		}
	}
	return false
}
