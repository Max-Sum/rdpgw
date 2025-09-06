package ntlm

import (
        "encoding/base64"
        "errors"
	"github.com/bolkedebruin/rdpgw/shared/auth"
        "github.com/patrickmn/go-cache"
        "github.com/m7913d/go-ntlm/ntlm"
	"fmt"
        "time"
)

const (
        cacheExpiration = time.Minute
        cleanupInterval = time.Minute * 5
)

type NTLMAuth struct {
        contextCache *cache.Cache
        
        // Information about the server, returned to the client during authentication
        ServerName string // e.g. EXAMPLE1
        DomainName string // e.g. EXAMPLE
        DnsServerName string // e.g. example1.example.com
        DnsDomainName string // e.g. example.com
        DnsTreeName string // e.g. example.com
}

func NewNTLMAuth () (*NTLMAuth) {
	return &NTLMAuth{
                contextCache: cache.New(cacheExpiration, cleanupInterval),
        }
}

func (h *NTLMAuth) Authenticate(message *auth.NtlmRequest) (*auth.NtlmResponse, error) {
	r := &auth.NtlmResponse{}
	r.Authenticated = false

	if message.Session == "" {
		return r, errors.New("Invalid (empty) session specified")
	}

	if message.NtlmMessage == "" {
		return r, errors.New("Empty NTLM message specified")
	}

	c := h.getContext(message.Session)
	err := c.Authenticate(message.NtlmMessage, r)

	if err != nil || r.Authenticated {
		h.removeContext(message.Session)
	}

	return r, err
}

func (h *NTLMAuth) getContext (session string) (*ntlmContext) {
	if c_, found := h.contextCache.Get(session); found {
                if c, ok := c_.(*ntlmContext); ok {
                        return c
                }
        }
        c := new(ntlmContext)
        c.h = h
	h.contextCache.Set(session, c, cache.DefaultExpiration)
        return c
}

func (h *NTLMAuth) removeContext (session string) {
	h.contextCache.Delete(session)
}

type ntlmContext struct {
        session ntlm.ServerSession
	h *NTLMAuth
}

func (c *ntlmContext) Authenticate(authorisationEncoded string, r *auth.NtlmResponse) (error) {
        authorisation, err := base64.StdEncoding.DecodeString(authorisationEncoded)
        if err != nil {
		return errors.New(fmt.Sprintf("Failed to decode NTLM Authorisation header: %s", err))
        }

        am, err := ntlm.ParseAuthenticateMessage(authorisation, 2)
        if err == nil {
		return c.authenticate(am, r)
        }

	return errors.New(fmt.Sprintf("Failed to parse NTLM Authorisation header: %s", err))
}

func (c *ntlmContext) authenticate(am *ntlm.AuthenticateMessage, r *auth.NtlmResponse) (error) {
        username := am.UserName.String()

	r.Authenticated = true
	r.Username = username
	return nil
}
