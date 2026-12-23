package common

import (
	"context"
	"errors"

	"github.com/flotte-sh/cli/integrations/openssh"
	"github.com/flotte-sh/cli/internal/apikey"
	"github.com/flotte-sh/cli/internal/auth"
	"github.com/flotte-sh/cli/internal/client"
	"github.com/flotte-sh/cli/internal/config"
	clierrors "github.com/flotte-sh/cli/internal/errors"
)

func RequireConfigAndAuth(root *Root, ctx context.Context, operation string, allowInteractive bool) (string, error) {
	key, err := root.takeAPIKey()
	if err != nil {
		return "", clierrors.Wrap(operation, err, clierrors.GetUserMessage(err))
	}
	if root.Config == nil {
		err := root.InitSettings()
		if key != "" && errors.Is(err, config.ErrConfigNotFound) {
			return "", clierrors.New(operation, nil, "no Flotte server configured - run 'flotte config --flotte-url <server-url>' first")
		}
		if err != nil {
			return "", clierrors.Wrap(operation, err, clierrors.GetUserMessage(err))
		}
	}
	if key != "" {
		return key, nil
	}
	token, err := auth.InitAuth(root.Config, ctx, allowInteractive)
	if err != nil {
		return "", clierrors.Wrap(operation, err, clierrors.GetUserMessage(err))
	}
	return token, nil
}

func RejectAPIKey(operation, message string) error {
	if !apikey.IsSet() {
		return nil
	}
	return clierrors.New(operation, nil, message)
}

func RequireSSHKey(operation string) (string, error) {
	pubKey, err := config.GetActiveSSHPublicKey()
	if err != nil {
		return "", clierrors.Wrap(operation, err, "failed to get SSH public key")
	}
	return pubKey, nil
}

func OpenSSHSession(root *Root) openssh.Session {
	return openssh.Session{
		Authenticate: func(ctx context.Context, operation string, allowInteractive bool) (string, error) {
			return RequireConfigAndAuth(root, ctx, operation, allowInteractive)
		},
		RequestCertificate: func(ctx context.Context, token, publicKey, hostKey, loginUser string) (*client.SshCertResponse, error) {
			return client.RequestCertificate(ctx, root.Config, token, publicKey, hostKey, loginUser)
		},
		RequireSSHKey: RequireSSHKey,
	}
}
