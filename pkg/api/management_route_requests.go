package api

import (
	"fmt"

	"github.com/bhangun/iket/pkg/config"
)

type managementRouteCreateRequest struct {
	ServiceName      string              `json:"service_name"`
	Route            config.RouterConfig `json:"route"`
	Path             string              `json:"path"`
	Method           string              `json:"method"`
	Methods          []string            `json:"methods"`
	RequireAuth      *bool               `json:"requireAuth"`
	RequireAuthSnake *bool               `json:"require_auth"`
	StripPath        *bool               `json:"stripPath"`
	StripPathSnake   *bool               `json:"strip_path"`
	RequireJwt       *bool               `json:"requireJwt"`
	RequireJWTSnake  *bool               `json:"require_jwt"`
	Enabled          *bool               `json:"enabled"`
	Backends         []config.Backend    `json:"backend"`
}

func (req managementRouteCreateRequest) RouteConfig() (config.RouterConfig, error) {
	routeConfig := req.Route
	if routeConfig.Path == "" {
		routeConfig.Path = req.Path
		routeConfig.Method = req.Method
		routeConfig.Methods = req.Methods
		routeConfig.Enabled = req.Enabled
		routeConfig.Backends = req.Backends
	}

	requireAuth, err := routeBooleanAliasValue("requireAuth", routeBoolAlias{Name: "requireAuth", Value: req.RequireAuth}, routeBoolAlias{Name: "require_auth", Value: req.RequireAuthSnake})
	if err != nil {
		return config.RouterConfig{}, err
	}
	if requireAuth != nil {
		routeConfig.RequireAuth = *requireAuth
	}

	stripPath, err := routeBooleanAliasValue("stripPath", routeBoolAlias{Name: "stripPath", Value: req.StripPath}, routeBoolAlias{Name: "strip_path", Value: req.StripPathSnake})
	if err != nil {
		return config.RouterConfig{}, err
	}
	if stripPath != nil {
		routeConfig.StripPath = *stripPath
	}

	requireJWT, err := routeBooleanAliasValue("requireJwt", routeBoolAlias{Name: "requireJwt", Value: req.RequireJwt}, routeBoolAlias{Name: "require_jwt", Value: req.RequireJWTSnake})
	if err != nil {
		return config.RouterConfig{}, err
	}
	if requireJWT != nil {
		routeConfig.RequireJwt = *requireJWT
	}

	if routeConfig.Enabled == nil {
		routeConfig.Enabled = config.NewBool(true)
	}
	return routeConfig, nil
}

type routeBoolAlias struct {
	Name  string
	Value *bool
}

func routeBooleanAliasValue(field string, aliases ...routeBoolAlias) (*bool, error) {
	var selected *routeBoolAlias
	for index := range aliases {
		alias := &aliases[index]
		if alias.Value == nil {
			continue
		}
		if selected == nil {
			selected = alias
			continue
		}
		if *selected.Value != *alias.Value {
			return nil, fmt.Errorf("%s aliases %q and %q disagree", field, selected.Name, alias.Name)
		}
	}
	if selected == nil {
		return nil, nil
	}
	return selected.Value, nil
}
