package idp

import (
	"context"
	"errors"

	"github.com/zitadel/oidc/v3/pkg/oidc"
)

// recheck looks the user of a sign-in up again when its application refreshes its
// tokens, returning who they are now, or nil if the provider can't look users up.
//
// A user who is gone or disabled has every sign-in ended, and one no longer in the
// application's groups has this sign-in ended: both answer invalid_grant, which
// applications take to mean the user must sign in again. If the directory can't be
// reached, the refresh fails with a server error and the token keeps working, so
// that an outage doesn't sign everyone out.
func (p *Provider) recheck(ctx context.Context, t *refreshToken) (*Identity, error) {
	username := t.user.Username
	if p.looker == nil {
		if t.offline {
			// Lookups were turned off since this offline sign-in was made, so it can't
			// be kept up any more.
			p.store.endSignIn(t.handle)
			return nil, oidc.ErrInvalidGrant().WithDescription("sign in again")
		}
		return nil, nil
	}
	user, err := p.looker.LookUp(ctx, username)
	if errors.Is(err, ErrAccountGone) {
		sessions, offline := p.store.endUser(username)
		p.log.Info().Str("username", username).Str("client", t.clientID).Int("sessions", sessions).Int("offline", offline).
			Msg("oidc: refresh refused: the account is gone or disabled, so its sign-ins have ended")
		return nil, oidc.ErrInvalidGrant().WithDescription("the account no longer exists or is disabled")
	}
	if err != nil {
		p.log.Error().Err(err).Str("username", username).Str("client", t.clientID).Msg("oidc: could not look the user up to refresh tokens")
		return nil, oidc.ErrServerError().WithDescription("the directory can't be reached; try again later")
	}
	if c, err := p.lookupClient(t.clientID); err == nil && !c.allows(user.Groups) {
		p.store.endSignIn(t.handle)
		p.log.Info().Str("username", username).Str("client", t.clientID).Msg("oidc: refresh refused: not in an allowed group any more")
		return nil, oidc.ErrInvalidGrant().WithDescription("%s isn't allowed to use %s any more", username, c.name)
	}
	return user, nil
}
