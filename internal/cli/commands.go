package cli

import (
	"context"
	"flag"
	"runtime"
	"strings"
	"time"

	"github.com/denvstack/denvstack/internal/config"
)

func (a *app) logout(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("logout", flag.ContinueOnError)
	forget := fs.Bool("forget-device", false, "also delete this device's key (the next login registers a new device)")
	if err := a.parseCmd("logout", fs, args); err != nil {
		return err
	}
	dir, cfg, err := a.loadConfig()
	if err != nil {
		return err
	}
	if hasSession(dir) && cfg.HasDevice() {
		face, ferr := a.resolveFace(cfg)
		told := false
		if ferr == nil {
			if l, lerr := a.lock(ctx); lerr == nil {
				rt, rerr := a.loadRefresh(cfg)
				if rerr == nil {
					if c, cerr := a.client(face); cerr == nil {
						if err := c.Logout(ctx, rt); err == nil {
							told = true
						} else {
							a.warnf("could not tell %s: %v", face, err)
						}
					}
				} else {
					_, msg := a.explain(ctx, rerr)
					a.warnf("%s", strings.TrimSuffix(msg, "."))
				}
				removeSession(dir)
				l.Release()
			} else {
				return lerr
			}
		}
		if !told {
			removeSession(dir)
			a.warnf("the local session was removed, but the face was not told; it ends by itself at %s, or revoke this device from the website", cfg.SessionExpiresAt)
		} else {
			a.printf("Signed out of %s.\n", face)
		}
	} else {
		a.printf("This device was not signed in.\n")
	}
	cfg.ClearSession()
	if *forget && cfg.HasDevice() {
		prot, err := a.protectorFor(cfg.Protector)
		if err != nil {
			return err
		}
		if err := prot.Delete(); err != nil {
			return fail(ExitKey, "could not delete the device key from %s: %v", prot.Describe(), err)
		}
		cfg.ClearDevice()
		a.printf("Deleted the device key; the next login registers a new device.\n")
	}
	return config.Save(dir, cfg)
}

func (a *app) whoami(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("whoami", flag.ContinueOnError)
	if err := a.parseCmd("whoami", fs, args); err != nil {
		return err
	}
	_, cfg, err := a.loadConfig()
	if err != nil {
		return err
	}
	face, err := a.resolveFace(cfg)
	if err != nil {
		return err
	}
	if cfg.Face != "" && face != cfg.Face {
		return fail(ExitSignIn, "This device is signed in to %s, not %s; run `denvstack login --face %s`.", cfg.Face, face, face)
	}
	c, err := a.client(face)
	if err != nil {
		return err
	}
	tr, err := a.refresh(ctx, c, cfg)
	if err != nil {
		return err
	}
	s, err := c.Session(ctx, tr.AccessToken)
	if err != nil {
		a.applyRefusal(cfg, err)
		return err
	}
	if !s.Active {
		return fail(ExitSignIn, "The face reports this device session as inactive; run `denvstack login`.")
	}
	if s.RecipientFingerprint != "" && s.RecipientFingerprint != cfg.RecipientFingerprint {
		a.warnf("the face holds key fingerprint %s for this device, but the local key is %s", s.RecipientFingerprint, cfg.RecipientFingerprint)
	}
	attested := "declared, not attested"
	if s.KeyProtectorAttested {
		attested = "attested"
	}
	a.printf("Face:            %s\n", face)
	a.printf("User id:         %d\n", s.UserID)
	a.printf("Organisation id: %d\n", s.OrganizationID)
	a.printf("Device id:       %d\n", s.DeviceID)
	a.printf("Key fingerprint: %s\n", s.RecipientFingerprint)
	a.printf("Key protector:   %s (%s)\n", s.KeyProtector, attested)
	if s.AuthTime > 0 {
		a.printf("Approved:        %s\n", formatEpoch(s.AuthTime))
	}
	if len(s.AMR) > 0 {
		a.printf("Approved with:   %s\n", strings.Join(s.AMR, ", "))
	}
	if s.MFATime != nil {
		a.printf("Second factor:   %s\n", formatEpoch(*s.MFATime))
	} else {
		a.printf("Second factor:   not recorded\n")
	}
	if s.Exp > 0 {
		a.printf("Access token:    expires %s\n", formatTime(time.Unix(s.Exp, 0).UTC().Format(time.RFC3339), a.env.Now()))
	}
	a.printf("Session ends:    %s\n", formatTime(s.SessionExpiresAt, a.env.Now()))
	return nil
}

func (a *app) device(_ context.Context, args []string) error {
	fs := flag.NewFlagSet("device", flag.ContinueOnError)
	if err := a.parseCmd("device", fs, args); err != nil {
		return err
	}
	dir, cfg, err := a.loadConfig()
	if err != nil {
		return err
	}
	if !cfg.HasDevice() {
		a.printf("This computer has no device key yet; `denvstack login --face https://<face>` creates one.\n")
		return nil
	}
	prot, err := a.protectorFor(cfg.Protector)
	if err != nil {
		return err
	}
	where := prot.Describe()
	if ok, err := prot.Exists(); err != nil || !ok {
		where += " (KEY MISSING)"
	}
	a.printf("Name:            %s\n", orDash(cfg.DeviceName))
	a.printf("Face:            %s\n", orDash(cfg.Face))
	if cfg.DeviceID != 0 {
		a.printf("Device id:       %d (organisation %d)\n", cfg.DeviceID, cfg.OrganizationID)
	} else {
		a.printf("Device id:       not registered in a current session\n")
	}
	a.printf("Recipient:       %s\n", cfg.Recipient)
	a.printf("Key fingerprint: %s\n", cfg.RecipientFingerprint)
	a.printf("Key protector:   %s, in %s (declared to the face, not attested)\n", cfg.KeyProtector, where)
	if cfg.KeyCreatedAt != "" {
		a.printf("Key created:     %s\n", formatAbs(cfg.KeyCreatedAt))
	}
	switch {
	case !hasSession(dir):
		a.printf("Session:         not signed in\n")
	case cfg.SessionExpiresAt != "":
		a.printf("Session ends:    %s\n", formatTime(cfg.SessionExpiresAt, a.env.Now()))
	default:
		a.printf("Session:         signed in (end unknown)\n")
	}
	a.printf("Configuration:   %s\n", dir)
	return nil
}

func (a *app) version(args []string) error {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	if err := a.parseCmd("version", fs, args); err != nil {
		return err
	}
	commit := ""
	if Commit != "" {
		commit = " " + Commit
	}
	a.printf("denvstack %s%s (%s, %s/%s)\n", Version, commit, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// formatEpoch shows Unix epoch seconds (UTC) in local time.
func formatEpoch(sec int64) string {
	return time.Unix(sec, 0).Local().Format("2006-01-02 15:04 MST")
}
