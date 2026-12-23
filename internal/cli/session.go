package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"filippo.io/age"

	"github.com/denvstack/denvstack/internal/authapi"
	"github.com/denvstack/denvstack/internal/config"
	"github.com/denvstack/denvstack/internal/devicekey"
	"github.com/denvstack/denvstack/internal/fsutil"
)

// The refresh credential is stored sealed (age X25519) to the device's own
// recipient in session.age. Writing it needs only the public recipient;
// reading it needs the unlocked device key. So it is protected exactly as the
// key is, and it is never written in plain text.

func sessionPath(dir string) string { return filepath.Join(dir, config.FileSession) }

func hasSession(dir string) bool {
	_, err := os.Stat(sessionPath(dir))
	return err == nil
}

func storeRefresh(dir, recipient, refresh string) error {
	sealed, err := devicekey.Seal(recipient, []byte(refresh))
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(sessionPath(dir), sealed, 0o600)
}

func removeSession(dir string) {
	_ = os.Remove(sessionPath(dir))
}

func (a *app) lock(ctx context.Context) (*fsutil.Lock, error) {
	if err := os.MkdirAll(a.dir, 0o700); err != nil {
		return nil, err
	}
	lctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return fsutil.AcquireLock(lctx, filepath.Join(a.dir, config.FileLock))
}

// loadIdentity unlocks the device key and checks it is the configured one.
func (a *app) loadIdentity(cfg *config.Config) (*age.X25519Identity, error) {
	if a.identity != nil && a.identity.Recipient().String() == cfg.Recipient {
		return a.identity, nil
	}
	prot, err := a.protectorFor(cfg.Protector)
	if err != nil {
		return nil, err
	}
	idStr, err := prot.Load()
	if err != nil {
		return nil, err
	}
	id, err := devicekey.Parse(idStr)
	if err != nil {
		return nil, fail(ExitKey, "%v", err)
	}
	if id.Recipient().String() != cfg.Recipient {
		return nil, fail(ExitKey, "the stored device key does not match the configured device; run `denvstack logout --forget-device`, then `denvstack login`")
	}
	a.identity = id
	return id, nil
}

// loadRefresh unlocks the device key and opens the stored refresh credential.
func (a *app) loadRefresh(cfg *config.Config) (string, error) {
	sealed, err := os.ReadFile(sessionPath(a.dir))
	if errors.Is(err, os.ErrNotExist) {
		return "", fail(ExitSignIn, "This device is not signed in; run `denvstack login`.")
	}
	if err != nil {
		return "", err
	}
	id, err := a.loadIdentity(cfg)
	if err != nil {
		return "", err
	}
	rt, err := devicekey.Open(id, sealed)
	if err != nil {
		return "", fail(ExitKey, "%v", err)
	}
	return string(rt), nil
}

// refresh exchanges the stored refresh credential for a new access token and
// stores the rotated refresh credential. The access token stays in memory.
//
// One refresh at a time: the session lock file serialises denvstack
// processes and authapi.Client serialises calls inside one. A lost answer is
// retried once with the same credential by authapi.Client.Refresh (the
// protocol's refresh grace); if that is lost too and the face may have acted
// on either attempt, the stored credential is no longer safe to present (a
// re-use outside the grace rule suspends the device), so it is removed.
func (a *app) refresh(ctx context.Context, c *authapi.Client, cfg *config.Config) (*authapi.TokenResponse, error) {
	if !cfg.HasDevice() || !hasSession(a.dir) {
		return nil, fail(ExitSignIn, "This device is not signed in; run `denvstack login`.")
	}
	l, err := a.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer l.Release()
	rt, err := a.loadRefresh(cfg)
	if err != nil {
		return nil, err
	}
	tr, err := c.Refresh(ctx, rt)
	if err != nil {
		var lost *authapi.RefreshLostError
		if errors.As(err, &lost) {
			if !lost.MaybeSpent {
				return nil, lost.Err
			}
			removeSession(a.dir)
			cfg.ClearSession()
			_ = config.Save(a.dir, cfg)
			return nil, fail(ExitSignIn, "The face did not answer the session refresh twice, so the stored session may already be used up; it was removed so that it cannot be replayed (which would suspend this device). Run `denvstack login`.")
		}
		a.applyRefusal(cfg, err)
		return nil, err
	}
	// The old credential is spent: store the new one before anything else.
	if err := storeRefresh(a.dir, cfg.Recipient, tr.RefreshToken); err != nil {
		return nil, err
	}
	cfg.DeviceID = tr.DeviceID
	cfg.OrganizationID = tr.OrganizationID
	cfg.SessionExpiresAt = tr.SessionExpiresAt
	if err := config.Save(a.dir, cfg); err != nil {
		return nil, err
	}
	return tr, nil
}

// applyRefusal wipes local state after a refusal that makes it useless
// (docs/PROTOCOL.md, "Local wipe rules").
func (a *app) applyRefusal(cfg *config.Config, err error) {
	e, ok := authapi.AsError(err)
	if !ok {
		return
	}
	if wipeBundles[e.Code] {
		// The sealed local secrets bundles of this face go first
		// (docs/PROTOCOL.md, "Local secrets", "Wipe rules").
		a.wipeFaceBundles(cfg.Face)
	}
	switch {
	case wipeDevice[e.Code]:
		removeSession(a.dir)
		// The WireGuard and SSH private keys, the VPN configuration and the
		// SSH host entry go with the device key (docs/PROTOCOL.md, "Removal").
		a.wipeUnified(context.Background(), cfg)
		a.identity = nil
		if prot, perr := a.protectorFor(cfg.Protector); perr == nil {
			if derr := prot.Delete(); derr != nil {
				a.warnf("could not delete the revoked device key from %s", prot.Describe())
			}
		}
		cfg.ClearDevice()
		_ = config.Save(a.dir, cfg)
	case wipeSession[e.Code]:
		removeSession(a.dir)
		if retireWG[e.Code] {
			a.retireWGKey(cfg, true)
		}
		cfg.ClearSession()
		_ = config.Save(a.dir, cfg)
	case e.Code == "approval_required":
		// The face removed the peer and the Git key: a new approval is
		// needed, and a new WireGuard key with it. The session is kept.
		a.retireWGKey(cfg, true)
		cfg.Registers, cfg.KeysApprovedAt = "", ""
		_ = config.Save(a.dir, cfg)
	}
}
