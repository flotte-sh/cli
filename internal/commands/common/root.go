package common

import (
	"github.com/flotte-sh/cli/internal/apikey"
	"github.com/flotte-sh/cli/internal/config"
	clierrors "github.com/flotte-sh/cli/internal/errors"
	"github.com/spf13/cobra"
)

type Root struct {
	*cobra.Command
	Config *config.ClientConfig
	Token  string
	apiKey string
}

func (r *Root) ClientConfig() (*config.ClientConfig, error) {
	if r.Config == nil {
		return nil, config.ErrConfigNotFound
	}
	return r.Config, nil
}

func (r *Root) takeAPIKey() (string, error) {
	if r.apiKey != "" {
		return r.apiKey, nil
	}
	key, err := apikey.Take()
	r.apiKey = key
	return key, err
}

func (r *Root) InitSettings() error {
	const operation = "root.initSettings"

	cfg, err := config.LoadOrCreate()
	if err != nil {
		if err == config.ErrConfigNotFound {
			return clierrors.New(operation, err, "no configuration found - please run 'flotte setup <server-url>' first")
		}
		return clierrors.Wrap(operation, err, "failed to load configuration")
	}

	r.Config = cfg
	return nil
}
