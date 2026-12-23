package cli

import (
	"context"
	"errors"
	"flag"
	"net/url"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/denvstack/denvstack/internal/authapi"
	"github.com/denvstack/denvstack/internal/config"
	"github.com/denvstack/denvstack/internal/devicekey"
	"github.com/denvstack/denvstack/internal/protector"
)

func (a *app) login(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	deviceName := fs.String("device-name", "", "name shown on the approval page (default: this computer's host name)")
	protFlag := fs.String("protector", "auto", "where to keep a new device key: auto, keychain or file")
	noBrowser := fs.Bool("no-browser", false, "do not try to open the browser")
	secretsOnly := fs.Bool("secrets-only", false, "register the secrets key only: make and send no VPN key and no Git SSH key")
	if err := a.parseCmd("login", fs, args); err != nil {
		return err
	}
	switch *protFlag {
	case "auto", protector.KindKeychain, protector.KindFile:
	default:
		return fail(ExitUsage, "--protector must be auto, keychain or file")
	}
	dir, cfg, err := a.loadConfig()
	if err != nil {
		return err
	}
	face, err := a.resolveFace(cfg)
	if err != nil {
		return err
	}
	if cfg.Face != "" && cfg.Face != face {
		a.warnf("switching face from %s to %s; the previous session on this computer is forgotten (the device key is kept)", cfg.Face, face)
		if n := a.wipeFaceBundles(cfg.Face); n > 0 {
			a.warnf("the stored secrets bundles of %s were deleted (%d)", cfg.Face, n)
		}
		removeSession(dir)
		if cfg.WGPublicKey != "" || cfg.SSHPublicKey != "" {
			// The VPN key and the Git SSH key belong to one face.
			a.warnf("the VPN key, the Git SSH key and the SSH host entry made for %s are deleted", cfg.Face)
			a.wipeUnified(ctx, cfg)
		}
		cfg.ClearSession()
	}
	cfg.Face = face

	c, err := a.client(face)
	if err != nil {
		return err
	}
	if err := a.checkClientPolicy(ctx, c); err != nil {
		return err
	}

	newID, err := a.ensureDeviceKey(cfg, *protFlag)
	if err != nil {
		return err
	}
	if *deviceName != "" {
		cfg.DeviceName = cleanDeviceName(*deviceName)
	}
	if cfg.DeviceName == "" {
		cfg.DeviceName = a.defaultDeviceName()
	}
	if err := config.Save(dir, cfg); err != nil {
		return err
	}

	// The unified device (docs/PROTOCOL.md, "Unified device"): offer a VPN
	// key and a Git SSH key with the sign-in. New keys stay in memory until
	// the face says it registered them, so an older face leaves no trace.
	var pk *pendingKeys
	req := authapi.CodeRequest{
		ClientID:        authapi.ClientID,
		DeviceName:      cfg.DeviceName,
		OS:              osName(),
		DeviceRecipient: cfg.Recipient,
		ClientVersion:   Version,
		KeyProtector:    cfg.KeyProtector,
	}
	if !*secretsOnly {
		if pk, err = a.prepareUnifiedKeys(cfg, face); err != nil {
			return err
		}
		req.WGPublicKey = pk.wgPub
		if pk.sshPub != nil {
			req.SSHPublicKey = pk.sshPub.Line
		}
	}
	cr, err := c.StartDeviceCode(ctx, req)
	if err != nil {
		return err
	}
	if err := a.persistUnifiedKeys(cfg, pk, cr.UnifiedDevice, face); err != nil {
		return err
	}
	if err := config.Save(dir, cfg); err != nil {
		return err
	}
	allowHTTP := isLoopbackFace(face)
	if !checkVerificationURI(cr.VerificationURI, allowHTTP) {
		return fail(ExitError, "the face sent a verification address that is not https; refusing to continue")
	}

	// Proof of possession (docs/PROTOCOL.md): open the challenge before the
	// person is asked to approve anything, so a key that cannot decrypt is
	// found now and not after they have spent a second factor. The proof
	// lives only in this function's memory and goes only into token polls.
	id := newID
	if id == nil {
		if id, err = a.loadIdentity(cfg); err != nil {
			return err
		}
	}
	proof, err := devicekey.OpenChallenge(id, cr.DeviceChallenge)
	if err != nil {
		return fail(ExitKey, "This device could not prove it holds its key: %v. Nothing was approved; if it happens again, run `denvstack logout --forget-device`, then `denvstack login`.", err)
	}

	a.printf("To approve this device, open\n\n    %s\n\nand enter the code\n\n    %s\n\n", cr.VerificationURI, cr.UserCode)
	a.printf("Device:          %s\n", cfg.DeviceName)
	a.printf("Key fingerprint: %s (check that the page shows the same)\n", cfg.RecipientFingerprint)
	if ud := cr.UnifiedDevice; ud != nil && pk != nil {
		if ud.Has("vpn") {
			a.printf("VPN key:         %s\n", pk.wgFP)
		}
		if ud.Has("git_ssh") && pk.sshPub != nil {
			a.printf("Git SSH key:     %s (%s)\n", pk.sshPub.Fingerprint, pk.sshPub.Type)
		}
		if ud.PasskeyRequired {
			a.printf("The approval page will ask for a passkey; an authenticator code is not enough for a VPN key or a Git key.\n")
		}
	}
	a.printf("\n")
	if cr.VerificationURIComplete != "" && checkVerificationURI(cr.VerificationURIComplete, allowHTTP) {
		if *noBrowser {
			a.printf("Or open %s\n", cr.VerificationURIComplete)
		} else if err := a.openBrowser(cr.VerificationURIComplete, allowHTTP); err == nil {
			a.printf("Opened %s in your browser; type or confirm the code there.\n", cr.VerificationURIComplete)
		} else {
			a.printf("Could not open a browser; open %s yourself.\n", cr.VerificationURIComplete)
		}
	}
	a.printf("Waiting for approval (the code is valid for %d minutes; Ctrl-C to stop)...\n", max(cr.ExpiresIn, 60)/60)

	tr, err := a.poll(ctx, c, cr, proof)
	if err != nil {
		return err
	}
	if tr.RecipientFingerprint != "" && tr.RecipientFingerprint != cfg.RecipientFingerprint {
		return fail(ExitError, "the face approved a different key fingerprint (%s) from this device's (%s); nothing was stored", tr.RecipientFingerprint, cfg.RecipientFingerprint)
	}
	ud := tr.UnifiedDevice
	if ud.Has("vpn") && ud.WGFingerprint != "" && ud.WGFingerprint != cfg.WGFingerprint {
		return fail(ExitError, "the face approved a different VPN key fingerprint (%s) from this computer's (%s); nothing was stored", ud.WGFingerprint, orDash(cfg.WGFingerprint))
	}
	if ud.Has("git_ssh") && ud.SSHFingerprint != "" && ud.SSHFingerprint != cfg.SSHFingerprint {
		return fail(ExitError, "the face approved a different SSH key fingerprint (%s) from this computer's (%s); nothing was stored", ud.SSHFingerprint, orDash(cfg.SSHFingerprint))
	}
	l, err := a.lock(ctx)
	if err != nil {
		return err
	}
	defer l.Release()
	if err := storeRefresh(dir, cfg.Recipient, tr.RefreshToken); err != nil {
		return err
	}
	cfg.DeviceID = tr.DeviceID
	cfg.OrganizationID = tr.OrganizationID
	cfg.SessionExpiresAt = tr.SessionExpiresAt
	cfg.Registers, cfg.KeysApprovedAt = "", ""
	if ud != nil {
		cfg.Registers, cfg.KeysApprovedAt = strings.Join(ud.Registers, ","), ud.KeysApprovedAt
		if !ud.Has("vpn") && cfg.WGPublicKey != "" {
			// This approval carried no VPN key, so the face removes the peer
			// of the earlier one, and that key can never come back.
			a.retireWGKey(cfg, true)
		}
	}
	if err := config.Save(dir, cfg); err != nil {
		return err
	}
	a.printf("\nSigned in: device %d in organisation %d on %s.\nThe device session ends %s.\n",
		tr.DeviceID, tr.OrganizationID, face, formatTime(tr.SessionExpiresAt, a.env.Now()))
	a.loginUnifiedSummary(pk, ud)
	return nil
}

// loginUnifiedSummary says plainly what the sign-in registered beyond the
// secrets key, and what it did not.
func (a *app) loginUnifiedSummary(pk *pendingKeys, ud *authapi.UnifiedDevice) {
	if pk == nil {
		return // --secrets-only: nothing was offered
	}
	if ud == nil {
		a.printf("No VPN key and no Git SSH key were registered: this face does not offer that yet (it is older than the feature, or has it switched off). Only the secrets sign-in is set up, and no new key was kept on this computer.\n")
		return
	}
	vpn, git := ud.Has("vpn"), ud.Has("git_ssh")
	if !vpn {
		a.printf("No VPN key was registered by this face.\n")
	}
	if !git {
		a.printf("No Git SSH key was registered by this face.\n")
	}
	if !vpn && !git {
		return
	}
	if !ud.PasskeyApproved {
		a.printf("The approval was not made with a passkey, so the VPN key and the Git SSH key cannot be used yet; run `denvstack login` again and approve with a passkey.\n")
		return
	}
	if vpn {
		a.printf("VPN key registered. Next: `denvstack vpn setup`.\n")
	}
	if git {
		a.printf("Git SSH key registered. Next: `denvstack ssh setup`.\n")
	}
}

// checkClientPolicy asks the face for its published client policy
// (GET /device/client-policy, docs/PROTOCOL.md "Client policy") and refuses to go on when device sign-in is
// off or this client is older than the published minimum. Any other answer
// (an older auth-api without the route, say) is not fatal: /device/code
// enforces the minimum too.
func (a *app) checkClientPolicy(ctx context.Context, c *authapi.Client) error {
	p, err := c.ClientPolicy(ctx)
	if err != nil {
		var te *authapi.TransportError
		if errors.As(err, &te) {
			return err
		}
		if e, ok := authapi.AsError(err); ok && e.Code == "device_auth_disabled" {
			return err
		}
		return nil
	}
	if versionBelow(Version, p.MinimumClientVersion) {
		return &authapi.Error{Status: 400, Code: "client_version_unsupported", MinimumClientVersion: p.MinimumClientVersion}
	}
	return nil
}

// ensureDeviceKey creates the device's age identity on first use and stores
// it with the chosen protector. The private half never leaves this function
// except into the protector and, when it was just created, to the caller
// (so login can open the device challenge without unlocking it again). It
// returns nil when an existing key is kept.
func (a *app) ensureDeviceKey(cfg *config.Config, want string) (*age.X25519Identity, error) {
	if cfg.HasDevice() {
		prot, err := a.protectorFor(cfg.Protector)
		if err != nil {
			return nil, err
		}
		if want != "auto" && want != cfg.Protector {
			return nil, fail(ExitUsage, "this device's key is already kept in %s; run `denvstack logout --forget-device` to start again with another protector", prot.Describe())
		}
		ok, err := prot.Exists()
		if err == nil && ok {
			return nil, nil
		}
		a.warnf("the device key is missing from %s; creating a new one", prot.Describe())
		cfg.ClearDevice()
	}

	kind := want
	if kind == "auto" {
		kind = protector.KindFile
		if a.keychainAvailable() {
			kind = protector.KindKeychain
		}
	}
	id, err := devicekey.Generate()
	if err != nil {
		return nil, err
	}
	prot, err := a.protectorFor(kind)
	if err != nil {
		return nil, err
	}
	if err := prot.Store(id.String()); err != nil {
		if want != "auto" || kind == protector.KindFile {
			var ee *exitError
			if errors.As(err, &ee) {
				return nil, err
			}
			return nil, fail(ExitKey, "could not store the device key: %v", err)
		}
		a.warnf("%v; using a passphrase-protected file instead", err)
		if prot, err = a.protectorFor(protector.KindFile); err != nil {
			return nil, err
		}
		if err := prot.Store(id.String()); err != nil {
			var ee *exitError
			if errors.As(err, &ee) {
				return nil, err
			}
			return nil, fail(ExitKey, "could not store the device key: %v", err)
		}
	}
	recipient := id.Recipient().String()
	fp, err := devicekey.Fingerprint(recipient)
	if err != nil {
		return nil, err
	}
	cfg.Protector = prot.Kind()
	cfg.KeyProtector = prot.Declared()
	cfg.Recipient = recipient
	cfg.RecipientFingerprint = fp
	cfg.KeyCreatedAt = a.env.Now().UTC().Format(time.RFC3339)
	a.printf("Created a new device key, kept in %s.\n", prot.Describe())
	return id, nil
}

// poll polls /device/token at the server's interval until approval, denial
// or expiry (RFC 8628 §3.4, §3.5), sending the device proof on every poll.
// A refusal other than authorization_pending / slow_down ends the loop; in
// particular device_proof_required and possession_failed are never retried.
func (a *app) poll(ctx context.Context, c *authapi.Client, cr *authapi.CodeResponse, proof string) (*authapi.TokenResponse, error) {
	interval := time.Duration(cr.Interval) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}
	life := time.Duration(cr.ExpiresIn) * time.Second
	if life <= 0 {
		life = 10 * time.Minute
	}
	deadline := a.env.Now().Add(life)
	backoff := interval
	for {
		if err := a.sleep(ctx, backoff); err != nil {
			return nil, err
		}
		if a.env.Now().After(deadline) {
			return nil, &authapi.Error{Status: 400, Code: "expired_token"}
		}
		tr, err := c.PollToken(ctx, cr.DeviceCode, proof)
		if err == nil {
			return tr, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		e, ok := authapi.AsError(err)
		if !ok {
			// Network trouble: back off exponentially (RFC 8628 §3.5), at
			// most a minute, until the code expires.
			backoff = min(backoff*2, time.Minute)
			continue
		}
		switch {
		case e.Code == "authorization_pending":
			if s := time.Duration(e.Interval) * time.Second; s > interval {
				interval = s
			}
		case e.Code == "slow_down" || e.OAuthError == "slow_down":
			if s := time.Duration(e.Interval) * time.Second; s > interval {
				interval = s
			} else {
				interval += 5 * time.Second
			}
		default:
			return nil, err
		}
		backoff = interval
	}
}

func isLoopbackFace(face string) bool {
	u, err := url.Parse(face)
	return err == nil && u.Scheme == "http" && authapi.IsLoopbackHost(u.Hostname())
}

func checkVerificationURI(raw string, allowHTTP bool) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	return u.Scheme == "https" || (allowHTTP && u.Scheme == "http" && authapi.IsLoopbackHost(u.Hostname()))
}
