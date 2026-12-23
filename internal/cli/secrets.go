package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"unicode"

	"github.com/denvstack/denvstack/internal/authapi"
	"github.com/denvstack/denvstack/internal/config"
	"github.com/denvstack/denvstack/internal/secretbundle"
)

// `denvstack secrets list`, `keys`, `run` and `wipe`: local secrets
// (docs/PROTOCOL.md "Local secrets", docs/LOCAL_SECRETS.md).
//
// The face seals one app's secrets of one environment to this device's key
// and answers only a call that came through this computer's DenvStack VPN.
// The client opens the bundle in memory and gives the values to exactly one
// command, as environment variables. It never writes a value to a file and
// never prints one; only the sealed bundle is cached. There is deliberately
// no command that writes values to a file.

const secretsUsage = `denvstack secrets: an app's secrets for one command on this computer

Usage:
  denvstack secrets list [--json]
  denvstack secrets keys --env ENV --service APP [--json]
  denvstack secrets run  --env ENV --service APP [--only KEY,KEY] [--clash secret|keep|fail]
                         [--fresh] -- COMMAND [ARGS...]
  denvstack secrets wipe

` + "`list`" + ` shows the environments and apps this computer may read, and why not for the others.
` + "`keys`" + ` shows the names of an app's secrets, never a value. ` + "`run`" + ` starts COMMAND with the values as
environment variables and returns its exit code; the values are opened in memory, are never
written to a file and are never printed by denvstack. ` + "`wipe`" + ` deletes the sealed bundles kept in
the cache directory.

The face answers only through the DenvStack VPN of this computer (` + "`denvstack vpn setup`" + `), and
never for a production or protected environment. A bundle is kept sealed for up to 8 hours, so
` + "`run`" + ` works without a call until then; ` + "`--fresh`" + ` asks for a new one. ENV is an environment's id,
or its name as ` + "`list`" + ` shows it. There is no command that writes values to a file.
See docs/LOCAL_SECRETS.md.
`

func (a *app) secrets(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(a.env.Stdout, secretsUsage)
		return nil
	}
	switch args[0] {
	case "list":
		return a.secretsList(ctx, args[1:])
	case "keys":
		return a.secretsKeys(ctx, args[1:])
	case "run":
		return a.secretsRun(ctx, args[1:])
	case "wipe":
		return a.secretsWipe(ctx, args[1:])
	case "export":
		return fail(ExitUsage, "denvstack has no command that writes secret values to a file; use `denvstack secrets run -- <command>`, which gives them to one command only.")
	}
	return fail(ExitUsage, "unknown command %q; see `denvstack secrets --help`", "secrets "+args[0])
}

// secretRefusals holds one sentence, with the next step, for every code of
// the local secrets routes (docs/PROTOCOL.md, "Local secrets", "Refusals").
// The device-state codes are worded in `refusals`. Every code of the
// contract's table has a sentence (TestEverySecretsCodeHasASentence reads
// the table from the document).
var secretRefusals = map[string]refusal{
	"local_secrets_disabled":     {ExitUnavailable, "Local secrets are not switched on for this face; nothing was delivered."},
	"origin_stamp_unconfirmed":   {ExitUnavailable, "Local secrets are not available on this face yet (its operator has not confirmed how it tells VPN traffic from other traffic); nothing was delivered."},
	"developer_devices_disabled": {ExitUnavailable, "Local secrets are not available on this face (it does not register computers with a VPN); nothing was delivered."},

	"auth_unavailable":              {ExitUnavailable, "The face could not check this device's session just now, so nothing was delivered; try again in a minute."},
	"device_auth_disabled":          {ExitUnavailable, "The face could not ask its sign-in service just now, so nothing was delivered; try again in a minute."},
	"vpn_origin_unavailable":        {ExitUnavailable, "The face could not tell whether this call came through the VPN, so nothing was delivered; try again in a minute."},
	"device_recipient_unverifiable": {ExitUnavailable, "The face could not check this device's key against its own keys, so nothing was delivered; try again in a minute."},
	"local_secrets_unavailable":     {ExitUnavailable, "The face could not deliver secrets just now; try again in a minute."},

	"invalid_token": {ExitSignIn, "The face did not accept this device's session, so the stored bundles were deleted; run `denvstack login`."},

	"passkey_approval_required": {ExitDenied, "This computer was not approved with a passkey, which local secrets need, so the stored bundles were deleted; run `denvstack login` and approve with a passkey."},
	"vpn_required":              {ExitVPN, "Connect the DenvStack VPN on this computer and try again (the face saw this call arrive from outside the VPN; `denvstack vpn status` checks the tunnel)."},
	"vpn_device_unknown":        {ExitVPN, "The face does not know the VPN address this call came from as an active VPN device; run `denvstack vpn setup`, switch on the tunnel it writes, and try again."},
	"vpn_identity_mismatch":     {ExitVPN, "The VPN this call came through belongs to another person; connect your own DenvStack VPN (`denvstack vpn setup`) and try again."},
	"vpn_device_mismatch":       {ExitVPN, "The VPN this call came through belongs to another of your computers; connect the DenvStack VPN that was set up on this computer (`denvstack vpn setup`) and try again."},
	"device_not_enrolled":       {ExitVPN, "This computer has no VPN registered on the face; run `denvstack vpn setup`, switch on the tunnel, and try again."},

	"environment_not_found": {ExitUsage, "The face has no such environment for your organisation; `denvstack secrets list` shows the names."},
	"no_environment_grant":  {ExitDenied, "You have no grant on this environment; ask an Owner or Admin of your organisation to give you access to it."},

	"production_environment": {ExitDenied, "This is a production environment; its secrets are never delivered to a computer."},
	"protected_environment":  {ExitDenied, "This environment is protected; its secrets are never delivered to a computer."},
	"production_branch":      {ExitDenied, "This app runs from a production branch; its secrets are never delivered to a computer."},

	"self_managed_not_supported":        {ExitDenied, "This environment is self-managed and not on the platform's own hosting, so its secrets cannot be delivered to a computer."},
	"customer_datacentre_not_supported": {ExitDenied, "This environment runs in your organisation's own datacentre and not on the platform's hosting, so its secrets cannot be delivered to a computer."},
	"datacentre_unverifiable":           {ExitUnavailable, "The face could not confirm that this environment runs on the platform's own hosting, so nothing was delivered; contact support if this goes on."},

	"environment_not_encrypted": {ExitDenied, "Secret encryption is off for this environment; an Owner or Admin must turn it on before its secrets can be delivered."},
	"environment_retired":       {ExitDenied, "This environment is retired, so nothing is delivered from it."},
	"namespace_not_ready":       {ExitUnavailable, "This environment is not ready yet; try again when it has finished setting up."},
	"app_branch_unknown":        {ExitUnavailable, "The face does not know which branch this app runs from, so nothing was delivered; deploy the app once, or contact support."},

	"service_unknown":        {ExitUsage, "This environment has no such app; `denvstack secrets list` shows the names."},
	"service_has_no_secrets": {ExitUsage, "This app has no secrets in this environment."},
	"key_missing":            {ExitUsage, "The app has no secret with one of the names asked for; `denvstack secrets keys` shows the names."},

	"invalid_request": {ExitError, "The face refused the request as malformed; this is a fault in this client, please report it."},
	"device_mismatch": {ExitError, "The face refused the request because it named another device; this is a fault in this client, please report it."},

	"device_recipient_refused": {ExitKey, "The face will not seal secrets to this device's key, so the stored bundles were deleted; run `denvstack logout --forget-device`, then `denvstack login`, to register a new key."},

	"recipient_mismatch":          {ExitUnavailable, "The face is not set up to deliver secrets for this environment (its keys do not match what it expects); contact support."},
	"editor_key_absent":           {ExitUnavailable, "The face is not set up to deliver secrets for this environment (a key it needs is missing); contact support."},
	"editor_image_unset":          {ExitUnavailable, "The face is not set up to deliver secrets (its secrets tool is not configured); contact support."},
	"editor_image_outdated":       {ExitUnavailable, "The face is not set up to deliver secrets (its secrets tool is too old); contact support."},
	"config_repo_not_provisioned": {ExitUnavailable, "The face is not set up to deliver secrets for this environment (its configuration store is not ready); contact support."},

	"bundle_in_progress": {ExitRateLimited, "A bundle for this app is already being made for this device; wait a few seconds and try again."},
	"rate_limited":       {ExitRateLimited, "The face is limiting local secrets requests; wait a minute and try again."},
	"bundle_timeout":     {ExitError, "The face did not finish making the bundle in time; try once more."},

	"export_failed":           {ExitError, "The face could not make a bundle it trusts, so nothing was delivered; try again later, and report it if it goes on."},
	"bundle_check_failed":     {ExitError, "The face made a bundle that failed its own check, so nothing was delivered; try again later, and report it if it goes on."},
	"config_repo_unreachable": {ExitError, "The face could not reach its configuration store, so nothing was delivered; try again later, and report it if it goes on."},
}

const msgNoLocalSecrets = "This face does not deliver local secrets (it is older than the feature); nothing was delivered."

// retryLater are the refusals that mean "the face could not check
// something": nothing was delivered, and a valid cached bundle may still be
// used.
var retryLater = map[string]bool{
	"auth_unavailable": true, "device_auth_disabled": true, "vpn_origin_unavailable": true,
	"device_recipient_unverifiable": true, "local_secrets_unavailable": true,
}

// wipeBundles are the codes after which every cached bundle of the face is
// deleted (docs/PROTOCOL.md, "Local secrets", "Wipe rules"). The contract
// names some of them for the local secrets routes only; the client wipes on
// them from any route, which is never less strict: without its session a
// cached bundle may not be used anyway.
var wipeBundles = map[string]bool{
	"device_revoked": true, "device_expired": true,
	"developer_profile_role": true, "developer_profile_mfa_missing": true,
	"device_suspended": true, "device_not_found": true, "account_inactive": true,
	"device_session_expired": true, "refresh_replayed": true, "invalid_token": true,
	"passkey_approval_required": true, "device_recipient_refused": true,
}

// plainText makes a piece of server text safe to show on one line: printable
// characters only, single spaces, a bounded length.
func plainText(s string, limit int) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsSpace(r) {
			r = ' '
		}
		if unicode.IsPrint(r) {
			b.WriteRune(r)
		}
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	if r := []rune(out); len(r) > limit {
		out = string(r[:limit]) + "…"
	}
	return out
}

// keyName reports whether s is a key name of the contract:
// [A-Za-z_][A-Za-z0-9_.-]*, at most 256 characters.
func keyName(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	for i, c := range s {
		switch {
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_':
		case i > 0 && (c >= '0' && c <= '9' || c == '.' || c == '-'):
		default:
			return false
		}
	}
	return true
}

// keyNames returns the names that have the contract's shape, for showing.
func keyNames(names []string) []string {
	var out []string
	for _, n := range names {
		if keyName(n) {
			out = append(out, n)
		}
	}
	return out
}

// describeSecretsRefusal turns a refusal of a local secrets route into an
// exit code and one sentence with the next step.
func describeSecretsRefusal(e *authapi.Error) (int, string) {
	if e.NoEnvelope && (e.Status == http.StatusNotFound || e.Status == http.StatusMethodNotAllowed) {
		return ExitUnavailable, msgNoLocalSecrets
	}
	switch e.Code {
	case "key_missing":
		if names := keyNames(e.Keys); len(names) > 0 && len(names) <= 20 {
			return ExitUsage, fmt.Sprintf("The app has no secret named %s; `denvstack secrets keys` shows the names.", strings.Join(names, ", "))
		}
	case "rate_limited":
		what := "local secrets requests"
		switch e.Scope {
		case "device":
			what = "how many bundles this device may ask for"
		case "address":
			what = "requests from this address"
		}
		wait := "a minute"
		if e.RetryAfter > 0 {
			wait = fmt.Sprintf("%d seconds", e.RetryAfter)
		}
		return ExitRateLimited, fmt.Sprintf("The face is limiting %s; wait %s and try again.", what, wait)
	case "device_recipient_refused":
		if plainWord(e.Reason) {
			r := secretRefusals[e.Code]
			return r.code, strings.Replace(r.msg, "this device's key,", "this device's key (reason: "+strings.ReplaceAll(e.Reason, "_", " ")+"),", 1)
		}
	}
	if r, ok := secretRefusals[e.Code]; ok {
		return r.code, r.msg
	}
	if r, ok := refusals[e.Code]; ok {
		return r.code, r.msg
	}
	if e.Code == "" {
		return ExitError, fmt.Sprintf("The face answered HTTP %d.", e.Status)
	}
	code := e.Code
	if !plainWord(code) {
		code = "an unknown code"
	}
	msg := strings.TrimRight(plainText(e.Message, 200), ". ")
	if e.Status == http.StatusConflict {
		if msg == "" {
			return ExitUnavailable, fmt.Sprintf("The face is not set up to deliver secrets for this environment (%s); contact support.", code)
		}
		return ExitUnavailable, fmt.Sprintf("The face is not set up to deliver secrets for this environment (%s): %s; contact support.", code, msg)
	}
	if msg == "" {
		return ExitError, fmt.Sprintf("The face refused the request (HTTP %d, %s).", e.Status, code)
	}
	return ExitError, fmt.Sprintf("The face refused the request (HTTP %d, %s): %s.", e.Status, code, msg)
}

// listReason is the sentence for an environment or app the device may not
// read: the client's own sentence for the code, else the face's.
func listReason(code, message string) string {
	if r, ok := secretRefusals[code]; ok {
		return r.msg
	}
	if r, ok := refusals[code]; ok {
		return r.msg
	}
	if m := strings.TrimRight(plainText(message, 200), ". "); m != "" {
		return m + "."
	}
	if plainWord(code) {
		return "The face does not deliver it (" + code + ")."
	}
	return "The face does not deliver it."
}

// tunnelUp reports whether a local network interface holds this device's
// VPN address, and which.
func (a *app) tunnelUp(cfg *config.Config) (string, bool) {
	want, err := netip.ParseAddr(cfg.VPNAddress)
	if err != nil {
		return "", false
	}
	addrs, err := a.interfaceAddrs()
	if err != nil {
		return "", false
	}
	for _, ia := range addrs {
		if ia.Addr == want {
			return ia.Interface, true
		}
	}
	return "", false
}

// secretsReady checks, before any local secrets call, that this device is
// signed in and that the DenvStack VPN of this computer is on. The face
// refuses a call from outside the tunnel anyway (`vpn_required`); this
// saves the round trip and names the fix.
func (a *app) secretsReady(dir string, cfg *config.Config) error {
	if !cfg.HasDevice() || !hasSession(dir) {
		return fail(ExitSignIn, "This device is not signed in; run `denvstack login`.")
	}
	face, err := a.resolveFace(cfg)
	if err != nil {
		return err
	}
	if cfg.Face != "" && face != cfg.Face {
		return fail(ExitSignIn, "This device is signed in to %s, not %s; run `denvstack login --face %s`.", cfg.Face, face, face)
	}
	switch {
	case cfg.WGPublicKey == "" || !cfg.HasRegistered("vpn"):
		return fail(ExitVPN, "Secrets are delivered only through the DenvStack VPN, and this computer has no VPN key registered with %s; run `denvstack login` (approve with a passkey), then `denvstack vpn setup`.", cfg.Face)
	case cfg.VPNAddress == "":
		return fail(ExitVPN, "Secrets are delivered only through the DenvStack VPN, and it is not set up on this computer; run `denvstack vpn setup`, switch the tunnel on, and try again.")
	}
	if _, ok := a.tunnelUp(cfg); !ok {
		name := cfg.VPNTunnel
		if name == "" {
			name = "the DenvStack tunnel"
		}
		return fail(ExitVPN, "Connect the DenvStack VPN on this computer and try again: switch on %s in your WireGuard client (`denvstack vpn status` shows whether it is on).", name)
	}
	return nil
}

// secretsCall makes one local secrets call with a fresh access token. A 401
// for the token itself is answered by one more refresh and one more try;
// every other refusal is turned into its sentence after the wipe rules.
func (a *app) secretsCall(ctx context.Context, cfg *config.Config, call func(c *authapi.Client, token string) error) error {
	c, err := a.client(cfg.Face)
	if err != nil {
		return err
	}
	for attempt := 0; ; attempt++ {
		tr, err := a.refresh(ctx, c, cfg)
		if err != nil {
			return noAnswer(err)
		}
		err = call(c, tr.AccessToken)
		if err == nil {
			return nil
		}
		e, ok := authapi.AsError(err)
		if ok && attempt == 0 && e.Status == http.StatusUnauthorized &&
			(e.Code == "invalid_token" || e.Code == "device_session_required") {
			continue
		}
		return a.secretsRefusal(cfg, err)
	}
}

// noAnswer adds, to "the face did not answer", where to look: these calls
// go through the tunnel, which may be up and pass no data.
func noAnswer(err error) error {
	var te *authapi.TransportError
	if errors.As(err, &te) {
		return fail(ExitError, "The face did not answer (%v). Local secrets are reached only through the DenvStack VPN; `denvstack vpn status` checks whether data passes through the tunnel.", te.Err)
	}
	return err
}

func (a *app) secretsRefusal(cfg *config.Config, err error) error {
	e, ok := authapi.AsError(err)
	if !ok {
		return noAnswer(err)
	}
	// The wipe rules: the cached bundles first, then the existing rule.
	a.applyRefusal(cfg, err)
	code, msg := describeSecretsRefusal(e)
	return &exitError{code: code, msg: msg, server: e.Code}
}

// --- list ---

type secretsListJSON struct {
	Face             string               `json:"face"`
	OrganizationID   int64                `json:"organization_id,omitempty"`
	DeviceID         int64                `json:"device_id,omitempty"`
	BundleTTLSeconds int                  `json:"bundle_ttl_seconds,omitempty"`
	Environments     []secretsListEnvJSON `json:"environments"`
}

type secretsListEnvJSON struct {
	ID      string `json:"id"`
	Slug    string `json:"slug,omitempty"`
	Display string `json:"display,omitempty"`
	Allowed bool   `json:"allowed"`
	Refusal string `json:"refusal,omitempty"`
	// Reason is one sentence: why this device may not read the environment.
	Reason   string               `json:"reason,omitempty"`
	Services []secretsListSvcJSON `json:"services"`
}

type secretsListSvcJSON struct {
	Service   string `json:"service"`
	Available bool   `json:"available"`
	Refusal   string `json:"refusal,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

func (a *app) secretsList(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("secrets list", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print the list as JSON")
	if err := a.parseCmd("secrets list", fs, args); err != nil {
		return err
	}
	dir, cfg, err := a.loadConfig()
	if err != nil {
		return err
	}
	a.sweepBundles()
	if err := a.secretsReady(dir, cfg); err != nil {
		return err
	}
	var list *authapi.LocalSecretsList
	if err := a.secretsCall(ctx, cfg, func(c *authapi.Client, token string) error {
		var cerr error
		list, cerr = c.LocalSecretsEnvironments(ctx, token)
		return cerr
	}); err != nil {
		return err
	}
	out := secretsListJSON{Face: cfg.Face, OrganizationID: list.OrganizationID, DeviceID: list.DeviceID,
		BundleTTLSeconds: list.BundleTTLSeconds, Environments: []secretsListEnvJSON{}}
	for _, e := range list.Environments {
		je := secretsListEnvJSON{ID: plainText(e.ID, 200), Slug: plainText(e.Slug, 100), Display: plainText(e.Display, 100),
			Allowed: e.Allowed, Services: []secretsListSvcJSON{}}
		if !e.Allowed {
			je.Refusal, je.Reason = plainText(e.Refusal, 60), listReason(e.Refusal, e.Message)
		} else {
			for _, s := range e.Services {
				js := secretsListSvcJSON{Service: plainText(s.Service, 200), Available: s.Available}
				if !s.Available {
					js.Refusal, js.Reason = plainText(s.Refusal, 60), listReason(s.Refusal, s.Message)
				}
				je.Services = append(je.Services, js)
			}
		}
		out.Environments = append(out.Environments, je)
	}
	if *asJSON {
		enc := json.NewEncoder(a.env.Stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		return enc.Encode(&out)
	}
	a.printf("Face: %s (organisation %d, device %d)\n", out.Face, out.OrganizationID, out.DeviceID)
	if out.BundleTTLSeconds > 0 {
		a.printf("A bundle is kept sealed on this computer for up to %s.\n", humanSeconds(out.BundleTTLSeconds))
	}
	if len(out.Environments) == 0 {
		a.printf("The face lists no environment for this device's organisation.\n")
		return nil
	}
	for _, e := range out.Environments {
		name := e.Display
		if name == "" {
			name = e.Slug
		}
		if name != "" && name != e.ID {
			a.printf("\n%s (%s)\n", name, e.ID)
		} else {
			a.printf("\n%s\n", e.ID)
		}
		if !e.Allowed {
			a.printf("  not delivered: %s\n", e.Reason)
			continue
		}
		if len(e.Services) == 0 {
			a.printf("  no app with secrets\n")
		}
		for _, s := range e.Services {
			if s.Available {
				a.printf("  %-24s available\n", s.Service)
			} else {
				a.printf("  %-24s not delivered: %s\n", s.Service, s.Reason)
			}
		}
	}
	a.printf("\nRun a command with an app's secrets: denvstack secrets run --env <environment> --service <app> -- <command>\n")
	return nil
}

func humanSeconds(n int) string {
	switch {
	case n%3600 == 0 && n >= 3600:
		if n == 3600 {
			return "1 hour"
		}
		return fmt.Sprintf("%d hours", n/3600)
	case n >= 60:
		return fmt.Sprintf("%d minutes", n/60)
	}
	return fmt.Sprintf("%d seconds", n)
}

// --- keys ---

func (a *app) secretsKeys(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("secrets keys", flag.ContinueOnError)
	envFlag := fs.String("env", "", "the environment: its id, or its name as `denvstack secrets list` shows it")
	svcFlag := fs.String("service", "", "the app")
	asJSON := fs.Bool("json", false, "print the names as JSON")
	if err := a.parseCmd("secrets keys", fs, args); err != nil {
		return err
	}
	if *envFlag == "" || *svcFlag == "" {
		return fail(ExitUsage, "give --env and --service; `denvstack secrets list` shows the names")
	}
	dir, cfg, err := a.loadConfig()
	if err != nil {
		return err
	}
	a.sweepBundles()
	if err := a.secretsReady(dir, cfg); err != nil {
		return err
	}
	envID, err := a.resolveEnvironment(ctx, cfg, *envFlag, *svcFlag)
	if err != nil {
		return err
	}
	var keys *authapi.LocalSecretsKeys
	if err := a.secretsCall(ctx, cfg, func(c *authapi.Client, token string) error {
		var cerr error
		keys, cerr = c.LocalSecretsKeys(ctx, token, envID, *svcFlag)
		return cerr
	}); err != nil {
		return err
	}
	names := keyNames(keys.Keys)
	sort.Strings(names)
	if *asJSON {
		enc := json.NewEncoder(a.env.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"face": cfg.Face, "environment": envID, "service": *svcFlag,
			"keys": append([]string{}, names...), "count": len(names)})
	}
	if len(names) == 0 {
		a.printf("%s has no secrets in %s.\n", *svcFlag, envID)
		return nil
	}
	for _, n := range names {
		a.printf("%s\n", n)
	}
	return nil
}

// resolveEnvironment turns what the person typed into an environment id. An
// id (it contains a colon) is used as it is; a name is looked up in the
// list, which also gives the reason at once when the environment or the app
// is not delivered.
func (a *app) resolveEnvironment(ctx context.Context, cfg *config.Config, arg, service string) (string, error) {
	if strings.Contains(arg, ":") {
		return arg, nil
	}
	var list *authapi.LocalSecretsList
	if err := a.secretsCall(ctx, cfg, func(c *authapi.Client, token string) error {
		var cerr error
		list, cerr = c.LocalSecretsEnvironments(ctx, token)
		return cerr
	}); err != nil {
		return "", err
	}
	var found []authapi.LocalSecretsEnvironment
	for _, e := range list.Environments {
		if e.ID == arg || e.Slug == arg || e.Display == arg {
			found = append(found, e)
		}
	}
	switch {
	case len(found) == 0:
		r := secretRefusals["environment_not_found"]
		return "", fail(r.code, "%s", r.msg)
	case len(found) > 1:
		ids := make([]string, 0, len(found))
		for _, e := range found {
			ids = append(ids, plainText(e.ID, 200))
		}
		return "", fail(ExitUsage, "More than one environment is called %q; give its id with --env: %s.", arg, strings.Join(ids, ", "))
	}
	e := found[0]
	if !e.Allowed {
		code := ExitDenied
		if r, ok := secretRefusals[e.Refusal]; ok {
			code = r.code
		}
		return "", fail(code, "%s", listReason(e.Refusal, e.Message))
	}
	for _, s := range e.Services {
		if s.Service == service && !s.Available {
			code := ExitDenied
			if r, ok := secretRefusals[s.Refusal]; ok {
				code = r.code
			}
			return "", fail(code, "%s", listReason(s.Refusal, s.Message))
		}
	}
	return e.ID, nil
}

// --- wipe ---

func (a *app) secretsWipe(_ context.Context, args []string) error {
	fs := flag.NewFlagSet("secrets wipe", flag.ContinueOnError)
	if err := a.parseCmd("secrets wipe", fs, args); err != nil {
		return err
	}
	n, err := a.wipeAllBundles()
	if err != nil {
		return fail(ExitError, "could not delete the stored bundles: %v", err)
	}
	switch n {
	case 0:
		a.printf("There was no stored bundle to delete.\n")
	case 1:
		a.printf("Deleted 1 stored bundle.\n")
	default:
		a.printf("Deleted %d stored bundles.\n", n)
	}
	a.printf("denvstack keeps secret values nowhere else on this computer; a command that is still running keeps the values it was started with.\n")
	return nil
}

// bundleSentence words a failed check of a bundle the face just sent. It
// names the reason, never content.
func bundleSentence(err error) error {
	var be *secretbundle.Error
	reason := "it could not be read"
	if errors.As(err, &be) {
		reason = be.Reason
	}
	return fail(ExitError, "The bundle the face sent failed this client's checks (%s), so it was not opened and not kept; try again, and report it if it goes on.", reason)
}
