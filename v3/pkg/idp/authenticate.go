package idp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/glauth/ldap"
)

// Identity is what a successful sign-in tells us about a user.
type Identity struct {
	Username  string
	Name      string
	GivenName string
	Surname   string
	Email     string
	Groups    []string
}

// ErrInvalidCredentials is returned for a wrong user name or password.
var ErrInvalidCredentials = errors.New("invalid user name or password")

// ErrAccountGone is returned by a UserLooker for a user who no longer exists or
// whose account is disabled.
var ErrAccountGone = errors.New("account doesn't exist or is disabled")

// Authenticator checks a user's password and looks up who they are.
type Authenticator interface {
	Authenticate(ctx context.Context, username, password string) (*Identity, error)
}

// UserLooker is an Authenticator that can also look a user up without their
// password, which the provider does when an application refreshes its tokens.
type UserLooker interface {
	// CanLookUp says whether lookups are set up.
	CanLookUp() bool
	// LookUp returns who the user is now, or ErrAccountGone.
	LookUp(ctx context.Context, username string) (*Identity, error)
}

// usernamePattern limits user names to characters that need no escaping in a DN or
// filter, which covers POSIX names and the names gloauth's backends produce.
var usernamePattern = regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._-]*$`)

// LDAPAuthenticator signs in by binding to an LDAP server as the user, then reads the
// user's own entry. It needs no service account: gloauth lets any user read themselves.
type LDAPAuthenticator struct {
	URL           string // ldap://host:port or ldaps://host:port
	BaseDN        string
	NameAttribute string
	// BindFormat is what the user binds as, with {username} and {baseDN} in it:
	// by default {nameAttribute}={username},{baseDN}, as gloauth names its users.
	// Active Directory's users bind as {username}@domain.
	BindFormat string
	// UserFilter finds the user's own entry, with {username} in it: by default
	// (&(objectClass=posixAccount)({nameAttribute}={username})). Active
	// Directory's are (&(objectClass=user)(sAMAccountName={username})).
	UserFilter string
	// LookupBindDN and LookupPassword are an account that can search for users, to
	// look them up without their password. Lookups aren't possible without one.
	LookupBindDN   string
	LookupPassword string
	TLSConfig      *tls.Config
	Timeout        time.Duration
}

// userAttributes are read from a user's entry.
var userAttributes = []string{"uid", "cn", "sAMAccountName", "displayName", "givenName", "sn", "mail", "memberOf",
	"accountStatus", "userAccountControl"}

// bindDN is what username binds as.
func (a *LDAPAuthenticator) bindDN(username string) string {
	if a.BindFormat == "" {
		return fmt.Sprintf("%s=%s,%s", a.NameAttribute, username, a.BaseDN)
	}
	return strings.NewReplacer("{username}", username, "{baseDN}", a.BaseDN).Replace(a.BindFormat)
}

// userFilter finds username's entry.
func (a *LDAPAuthenticator) userFilter(username string) string {
	if a.UserFilter == "" {
		return fmt.Sprintf("(&(objectClass=posixAccount)(%s=%s))", a.NameAttribute, username)
	}
	return strings.ReplaceAll(a.UserFilter, "{username}", username)
}

func (a *LDAPAuthenticator) Authenticate(ctx context.Context, username, password string) (*Identity, error) {
	if !usernamePattern.MatchString(username) || password == "" {
		return nil, ErrInvalidCredentials
	}
	conn, done, err := a.connect(ctx)
	if err != nil {
		return nil, err
	}
	defer done()

	if err := conn.Bind(a.bindDN(username), password); err != nil {
		var lerr *ldap.Error
		if errors.As(err, &lerr) && (lerr.ResultCode == ldap.LDAPResultInvalidCredentials ||
			lerr.ResultCode == ldap.LDAPResultUnwillingToPerform) {
			return nil, ErrInvalidCredentials
		}
		return nil, fmt.Errorf("binding to %s: %w", a.URL, err)
	}
	entries, err := a.findUser(conn, username)
	if err != nil {
		return nil, err
	}
	if len(entries) != 1 {
		return nil, fmt.Errorf("reading %s's entry: found %d entries", username, len(entries))
	}
	return a.identityFromEntry(username, entries[0]), nil
}

// CanLookUp says whether there is a lookup account.
func (a *LDAPAuthenticator) CanLookUp() bool {
	return a.LookupBindDN != ""
}

// LookUp reads a user's entry as the lookup account. A user with no entry, or
// whose entry says the account is disabled, is ErrAccountGone.
func (a *LDAPAuthenticator) LookUp(ctx context.Context, username string) (*Identity, error) {
	if !usernamePattern.MatchString(username) {
		return nil, ErrAccountGone
	}
	conn, done, err := a.connect(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	if err := conn.Bind(a.LookupBindDN, a.LookupPassword); err != nil {
		return nil, fmt.Errorf("binding to %s as the lookup account: %w", a.URL, err)
	}
	entries, err := a.findUser(conn, username)
	if err != nil {
		return nil, err
	}
	switch {
	case len(entries) == 0:
		if err := a.checkSeesUsers(conn); err != nil {
			return nil, err
		}
		return nil, ErrAccountGone
	case len(entries) > 1:
		return nil, fmt.Errorf("reading %s's entry: found %d entries", username, len(entries))
	case disabled(entries[0]):
		return nil, ErrAccountGone
	}
	return a.identityFromEntry(username, entries[0]), nil
}

// connect dials the server. Calling done closes the connection.
func (a *LDAPAuthenticator) connect(ctx context.Context) (conn *ldap.Conn, done func(), err error) {
	conn, err = a.dial()
	if err != nil {
		return nil, nil, err
	}
	// The client has no request timeouts, so closing the connection ends a stalled exchange.
	stop := context.AfterFunc(ctx, conn.Close)
	timer := time.AfterFunc(a.timeout(), conn.Close)
	return conn, func() {
		timer.Stop()
		stop()
		conn.Close()
	}, nil
}

// findUser searches for username's entry.
func (a *LDAPAuthenticator) findUser(conn *ldap.Conn, username string) ([]*ldap.Entry, error) {
	res, err := conn.Search(ldap.NewSearchRequest(a.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		2, 0, false, a.userFilter(username), userAttributes, nil))
	if err != nil {
		// Including noSuchObject, for a base DN that doesn't exist: that is a mistake in
		// the config, not a user who is gone.
		return nil, fmt.Errorf("reading %s's entry: %w", username, err)
	}
	return res.Entries, nil
}

// checkSeesUsers fails unless the lookup account can see a user other than itself,
// so that a user it can't find is gone, not hidden from it.
func (a *LDAPAuthenticator) checkSeesUsers(conn *ldap.Conn) error {
	res, err := conn.Search(ldap.NewSearchRequest(a.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		2, 0, false, a.userFilter("*"), []string{"dn"}, nil))
	if err != nil {
		var lerr *ldap.Error
		if errors.As(err, &lerr) && lerr.ResultCode == ldap.LDAPResultSizeLimitExceeded {
			return nil // more than one, so not just itself
		}
		return fmt.Errorf("checking the lookup account can see users: %w", err)
	}
	// gloauth lets every account see its own entry, which may be under another DN
	// than the one it binds as, so entries are compared by name.
	self := firstRDNValue(a.LookupBindDN)
	for _, e := range res.Entries {
		if !strings.EqualFold(firstRDNValue(e.DN), self) {
			return nil
		}
	}
	return fmt.Errorf("the lookup account %s can't see any users under %s: it needs to be able to search them", a.LookupBindDN, a.BaseDN)
}

// disabled says whether an entry is of a disabled account: gloauth's backends say
// so with accountStatus, and Active Directory with a flag in userAccountControl.
// Temporary lockouts, as after too many wrong passwords, don't count.
func disabled(e *ldap.Entry) bool {
	if strings.EqualFold(e.GetAttributeValue("accountStatus"), "inactive") {
		return true
	}
	const adAccountDisable = 0x2
	uac, err := strconv.ParseInt(e.GetAttributeValue("userAccountControl"), 10, 64)
	return err == nil && uac&adAccountDisable != 0
}

func (a *LDAPAuthenticator) dial() (*ldap.Conn, error) {
	u, err := url.Parse(a.URL)
	if err != nil {
		return nil, fmt.Errorf("LDAP URL %q: %w", a.URL, err)
	}
	timeout := a.timeout()
	switch u.Scheme {
	case "ldap":
		return ldap.DialTimeout("tcp", u.Host, timeout)
	case "ldaps":
		return ldap.DialTLSDialer("tcp", u.Host, a.TLSConfig, &net.Dialer{Timeout: timeout})
	default:
		return nil, fmt.Errorf("LDAP URL %q: scheme must be ldap or ldaps", a.URL)
	}
}

func (a *LDAPAuthenticator) timeout() time.Duration {
	if a.Timeout == 0 {
		return 10 * time.Second
	}
	return a.Timeout
}

// identityFromEntry is who the user typed as username is. Their name is as their entry
// has it, so it doesn't depend on the case it was typed in.
func (a *LDAPAuthenticator) identityFromEntry(username string, e *ldap.Entry) *Identity {
	id := &Identity{
		Username:  canonicalUsername(username, e, a.NameAttribute, "uid", "sAMAccountName", "cn"),
		Name:      firstOf(e.GetAttributeValue("displayName"), e.GetAttributeValue("cn")),
		GivenName: e.GetAttributeValue("givenName"),
		Surname:   e.GetAttributeValue("sn"),
		Email:     e.GetAttributeValue("mail"),
	}
	for _, dn := range e.GetAttributeValues("memberOf") {
		if name := firstRDNValue(dn); name != "" {
			id.Groups = append(id.Groups, name)
		}
	}
	return id
}

// canonicalUsername is the value of the first of attrs in the entry that is username
// in some case, or else username in lower case.
func canonicalUsername(username string, e *ldap.Entry, attrs ...string) string {
	for _, attr := range attrs {
		for _, v := range e.GetAttributeValues(attr) {
			if strings.EqualFold(v, username) {
				return v
			}
		}
	}
	return strings.ToLower(username)
}

// firstRDNValue returns "admins" for "ou=admins,ou=groups,dc=example,dc=com".
func firstRDNValue(dn string) string {
	rdn, _, _ := strings.Cut(dn, ",")
	_, value, ok := strings.Cut(rdn, "=")
	if !ok {
		return ""
	}
	return value
}

func firstOf(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
