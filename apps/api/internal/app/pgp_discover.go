package app

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	zBase32Alphabet        = "ybndrfg8ejkmcpqxot1uwisza345h769"
	pgpDiscoverTimeout     = 3500 * time.Millisecond
	pgpDiscoverMaxHKPKeys  = 3
	pgpDiscoverArmorBegin  = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
	pgpPublishPrivBegin    = "-----BEGIN PGP PRIVATE KEY BLOCK-----"
	pgpPublishTimeout      = 8 * time.Second
	pgpPublishMaxRespBytes = 64 * 1024
	pgpOpenPGPManageURL    = "https://keys.openpgp.org/manage"
	pgpDiscoverMaxDoHBytes = 256 * 1024
	pgpDiscoverMaxIdxBytes = 64 * 1024
	pgpRateWindow          = time.Minute
	pgpDiscoverRateLimit   = 30
	pgpPublishRateLimit    = 5
	pgpRateMaxKeys         = 4096
)

type pgpRateBucket struct {
	windowStart time.Time
	count       int
}

type pgpRateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*pgpRateBucket
}

func (l *pgpRateLimiter) allow(key string, limit int, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.buckets == nil {
		l.buckets = make(map[string]*pgpRateBucket)
	}
	if b, ok := l.buckets[key]; ok {
		if now.Sub(b.windowStart) >= pgpRateWindow {
			b.windowStart = now
			b.count = 1
			return true
		}
		if b.count >= limit {
			return false
		}
		b.count++
		return true
	}
	if len(l.buckets) >= pgpRateMaxKeys {
		for k, existing := range l.buckets {
			if now.Sub(existing.windowStart) >= pgpRateWindow {
				delete(l.buckets, k)
			}
		}
		if len(l.buckets) >= pgpRateMaxKeys {
			return false
		}
	}
	l.buckets[key] = &pgpRateBucket{windowStart: now, count: 1}
	return true
}

func (a *App) pgpNow() time.Time {
	if a.now != nil {
		return a.now().UTC()
	}
	return time.Now().UTC()
}

var (
	pgpDiscoverDomainRE   = regexp.MustCompile(`(?i)^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)
	pgpDiscoverHex40RE    = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
	pgpDiscoverHex16RE    = regexp.MustCompile(`^[0-9a-fA-F]{16}$`)
	pgpDiscoverNumericRE  = regexp.MustCompile(`^\d+$`)
	pgpDiscoverRFC3597RE  = regexp.MustCompile(`^\\#\s+(\d+)\s+([0-9a-fA-F\s]+)$`)
	pgpDiscoverReserved   = []string{".local", ".internal", ".lan", ".localhost", ".arpa", ".invalid", ".onion"}
	pgpDiscoverHTTPClient = newPGPDiscoverHTTPClient()
	pgpDiscoverVKSBase    = "https://keys.openpgp.org"
	pgpDiscoverHKPBase    = "https://keyserver.ubuntu.com/pks/lookup"
	pgpDiscoverDoHBase    = "https://cloudflare-dns.com/dns-query"
)

type pgpDiscoverItem struct {
	Source           string `json:"source"`
	PublicKeyArmored string `json:"publicKeyArmored,omitempty"`
	KeyDataBase64    string `json:"keyDataBase64,omitempty"`
}

type pgpDiscoverError struct {
	Source string `json:"source"`
	Reason string `json:"reason"`
}

type parsedPGPDiscoverQuery struct {
	Query     string
	QueryType string
	Local     string
	Domain    string
}

var pgpDiscoverSpecialNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
}

func isPublicPGPDiscoverIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok || !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	if addr.Is6() && !netip.MustParsePrefix("2000::/3").Contains(addr) {
		return false
	}
	for _, prefix := range pgpDiscoverSpecialNetworks {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

func newPGPDiscoverHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: pgpDiscoverTimeout}
	transport := &http.Transport{
		// Never honor proxy environment variables for user-driven discovery.
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 || len(ips) > 64 {
				return nil, errors.New("no resolved addresses")
			}
			for _, ipAddr := range ips {
				if !isPublicPGPDiscoverIP(ipAddr.IP) {
					return nil, errors.New("blocked non-public address")
				}
			}
			for _, ipAddr := range ips {
				conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
				if dialErr == nil {
					return conn, nil
				}
			}
			return nil, errors.New("failed to connect to resolved address")
		},
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		ResponseHeaderTimeout: pgpDiscoverTimeout,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   pgpDiscoverTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func zBase32Encode(data []byte) string {
	var out strings.Builder
	var buf uint32
	bits := 0
	for _, b := range data {
		buf = (buf << 8) | uint32(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out.WriteByte(zBase32Alphabet[(buf>>bits)&0x1f])
		}
	}
	if bits > 0 {
		out.WriteByte(zBase32Alphabet[(buf<<(5-bits))&0x1f])
	}
	return out.String()
}

func isPublicPGPDiscoverDomain(domain string) bool {
	lower := strings.ToLower(strings.TrimSpace(domain))
	if lower == "" || len(lower) > 253 || !pgpDiscoverDomainRE.MatchString(lower) {
		return false
	}
	parts := strings.Split(lower, ".")
	if pgpDiscoverNumericRE.MatchString(parts[len(parts)-1]) {
		return false
	}
	for _, suffix := range pgpDiscoverReserved {
		if strings.HasSuffix(lower, suffix) {
			return false
		}
	}
	return true
}

func parsePGPDiscoverQuery(raw string) (*parsedPGPDiscoverQuery, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 254 {
		return nil, false
	}
	if strings.Contains(trimmed, "@") {
		parts := strings.Split(trimmed, "@")
		if len(parts) != 2 {
			return nil, false
		}
		local := parts[0]
		domain := strings.ToLower(parts[1])
		if local == "" || len(local) > 64 {
			return nil, false
		}
		for _, ch := range local {
			if ch <= 0x20 || ch == 0x7f {
				return nil, false
			}
		}
		if !isPublicPGPDiscoverDomain(domain) {
			return nil, false
		}
		return &parsedPGPDiscoverQuery{
			Query:     strings.ToLower(local) + "@" + domain,
			QueryType: "email",
			Local:     local,
			Domain:    domain,
		}, true
	}

	cleaned := strings.ReplaceAll(trimmed, " ", "")
	cleaned = strings.TrimPrefix(strings.TrimPrefix(cleaned, "0x"), "0X")
	if pgpDiscoverHex40RE.MatchString(cleaned) {
		return &parsedPGPDiscoverQuery{
			Query:     strings.ToUpper(cleaned),
			QueryType: "fingerprint",
		}, true
	}
	if pgpDiscoverHex16RE.MatchString(cleaned) {
		return &parsedPGPDiscoverQuery{
			Query:     strings.ToUpper(cleaned),
			QueryType: "keyid",
		}, true
	}
	return nil, false
}

func parsePGPDiscoverSources(raw string) []string {
	defaults := []string{"wkd", "openpgp"}
	if strings.TrimSpace(raw) == "" {
		return defaults
	}
	allowed := map[string]bool{
		"wkd":     true,
		"openpgp": true,
		"hkp":     true,
		"dane":    true,
	}
	seen := map[string]bool{}
	var out []string
	for _, tok := range strings.Split(raw, ",") {
		name := strings.ToLower(strings.TrimSpace(tok))
		if allowed[name] && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	if len(out) == 0 {
		return defaults
	}
	return out
}

func pgpDiscoverFetch(ctx context.Context, targetURL, accept string, maxBytes int64) (int, []byte, string) {
	reqCtx, cancel := context.WithTimeout(ctx, pgpDiscoverTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return 0, nil, "invalid_url"
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	res, err := pgpDiscoverHTTPClient.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
			return 0, nil, "timeout"
		}
		return 0, nil, "network_error"
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return res.StatusCode, nil, ""
	}
	if res.ContentLength > maxBytes {
		return res.StatusCode, nil, "response_too_large"
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxBytes+1))
	if err != nil {
		return res.StatusCode, nil, "network_error"
	}
	if int64(len(body)) > maxBytes {
		return res.StatusCode, nil, "response_too_large"
	}
	return res.StatusCode, body, ""
}

func queryPGPWKD(ctx context.Context, q *parsedPGPDiscoverQuery) ([]pgpDiscoverItem, *pgpDiscoverError) {
	if q.QueryType != "email" || q.Local == "" || q.Domain == "" {
		return nil, nil
	}
	lowerLocal := strings.ToLower(q.Local)
	sum := sha1.Sum([]byte(lowerLocal))
	hash := zBase32Encode(sum[:])
	escapedLocal := url.QueryEscape(lowerLocal)
	urls := []string{
		fmt.Sprintf("https://openpgpkey.%s/.well-known/openpgpkey/%s/hu/%s?l=%s", q.Domain, q.Domain, hash, escapedLocal),
		fmt.Sprintf("https://%s/.well-known/openpgpkey/hu/%s?l=%s", q.Domain, hash, escapedLocal),
	}
	lastErr := ""
	for _, target := range urls {
		status, body, reason := pgpDiscoverFetch(ctx, target, "application/octet-stream, application/pgp-keys", maxPGPArmoredKeyBytes)
		if reason != "" {
			lastErr = reason
			continue
		}
		if status == http.StatusOK && len(body) > 0 {
			text := strings.TrimSpace(string(body))
			if strings.HasPrefix(text, pgpDiscoverArmorBegin) {
				if isValidArmoredPublicKey(text) == nil {
					return []pgpDiscoverItem{{Source: "wkd", PublicKeyArmored: text}}, nil
				}
				continue
			}
			if body[0]&0x80 != 0 {
				if _, err := validatePublicKeyPackets(body); err == nil {
					return []pgpDiscoverItem{{Source: "wkd", KeyDataBase64: base64.StdEncoding.EncodeToString(body)}}, nil
				}
			}
		}
		if status != http.StatusOK && status != http.StatusNotFound {
			lastErr = fmt.Sprintf("http_%d", status)
		}
	}
	if lastErr != "" {
		return nil, &pgpDiscoverError{Source: "wkd", Reason: lastErr}
	}
	return nil, nil
}

func queryPGPOpenPGP(ctx context.Context, q *parsedPGPDiscoverQuery) ([]pgpDiscoverItem, *pgpDiscoverError) {
	var target string
	switch q.QueryType {
	case "email":
		target = pgpDiscoverVKSBase + "/vks/v1/by-email/" + url.PathEscape(q.Query)
	case "fingerprint":
		target = pgpDiscoverVKSBase + "/vks/v1/by-fingerprint/" + q.Query
	default:
		target = pgpDiscoverVKSBase + "/vks/v1/by-keyid/" + q.Query
	}
	status, body, reason := pgpDiscoverFetch(ctx, target, "application/pgp-keys, text/plain", maxPGPArmoredKeyBytes)
	if reason != "" {
		return nil, &pgpDiscoverError{Source: "openpgp", Reason: reason}
	}
	if status == http.StatusNotFound {
		return nil, nil
	}
	if status != http.StatusOK {
		return nil, &pgpDiscoverError{Source: "openpgp", Reason: fmt.Sprintf("http_%d", status)}
	}
	text := strings.TrimSpace(string(body))
	if strings.Contains(text, pgpDiscoverArmorBegin) && isValidArmoredPublicKey(text) == nil {
		return []pgpDiscoverItem{{Source: "openpgp", PublicKeyArmored: text}}, nil
	}
	return nil, nil
}

type hkpIndexCandidate struct {
	id      string
	created int64
}

func parseHKPIndexCandidates(raw string) []string {
	var items []hkpIndexCandidate
	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "pub:") {
			continue
		}
		cols := strings.Split(line, ":")
		if len(cols) < 2 {
			continue
		}
		id := strings.ToUpper(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(cols[1]), "0x"), "0X"))
		if len(id) < 8 || len(id) > 40 {
			continue
		}
		if _, err := hex.DecodeString(id); err != nil {
			continue
		}
		if len(cols) > 6 {
			flags := strings.ToLower(cols[6])
			if strings.ContainsAny(flags, "rde") {
				continue
			}
		}
		var created int64
		if len(cols) > 4 {
			created, _ = strconv.ParseInt(strings.TrimSpace(cols[4]), 10, 64)
		}
		items = append(items, hkpIndexCandidate{id: id, created: created})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].created > items[j].created })
	seen := map[string]bool{}
	var out []string
	for _, it := range items {
		if seen[it.id] {
			continue
		}
		seen[it.id] = true
		out = append(out, it.id)
		if len(out) >= pgpDiscoverMaxHKPKeys {
			break
		}
	}
	return out
}

func queryPGPHKP(ctx context.Context, q *parsedPGPDiscoverQuery) ([]pgpDiscoverItem, *pgpDiscoverError) {
	if q.QueryType == "fingerprint" || q.QueryType == "keyid" {
		target := pgpDiscoverHKPBase + "?op=get&options=mr&search=0x" + q.Query
		status, body, reason := pgpDiscoverFetch(ctx, target, "", maxPGPArmoredKeyBytes)
		if reason != "" {
			return nil, &pgpDiscoverError{Source: "hkp", Reason: reason}
		}
		if status == http.StatusNotFound {
			return nil, nil
		}
		if status != http.StatusOK {
			return nil, &pgpDiscoverError{Source: "hkp", Reason: fmt.Sprintf("http_%d", status)}
		}
		text := strings.TrimSpace(string(body))
		if strings.Contains(text, pgpDiscoverArmorBegin) && isValidArmoredPublicKey(text) == nil {
			return []pgpDiscoverItem{{Source: "hkp", PublicKeyArmored: text}}, nil
		}
		return nil, nil
	}

	idxURL := pgpDiscoverHKPBase + "?op=index&options=mr&exact=on&search=" + url.QueryEscape(q.Query)
	status, body, reason := pgpDiscoverFetch(ctx, idxURL, "", pgpDiscoverMaxIdxBytes)
	if reason != "" {
		return nil, &pgpDiscoverError{Source: "hkp", Reason: reason}
	}
	if status == http.StatusNotFound {
		return nil, nil
	}
	if status != http.StatusOK {
		return nil, &pgpDiscoverError{Source: "hkp", Reason: fmt.Sprintf("http_%d", status)}
	}
	keyIDs := parseHKPIndexCandidates(string(body))
	var out []pgpDiscoverItem
	for _, id := range keyIDs {
		getURL := pgpDiscoverHKPBase + "?op=get&options=mr&search=0x" + id
		gStatus, gBody, gReason := pgpDiscoverFetch(ctx, getURL, "", maxPGPArmoredKeyBytes)
		if gReason != "" || gStatus != http.StatusOK {
			continue
		}
		text := strings.TrimSpace(string(gBody))
		if strings.Contains(text, pgpDiscoverArmorBegin) && isValidArmoredPublicKey(text) == nil {
			out = append(out, pgpDiscoverItem{Source: "hkp", PublicKeyArmored: text})
		}
	}
	return out, nil
}

func parseOpenPGPKeyRDataBytes(raw string) ([]byte, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, false
	}
	if m := pgpDiscoverRFC3597RE.FindStringSubmatch(trimmed); len(m) == 3 {
		expected, err := strconv.Atoi(m[1])
		if err != nil || expected <= 0 || expected > maxPGPArmoredKeyBytes {
			return nil, false
		}
		cleanHex := strings.ReplaceAll(m[2], " ", "")
		decoded, err := hex.DecodeString(cleanHex)
		if err != nil || len(decoded) != expected {
			return nil, false
		}
		return decoded, true
	}
	cleanHex := strings.ReplaceAll(trimmed, " ", "")
	if decoded, err := hex.DecodeString(cleanHex); err == nil && len(decoded) > 0 && len(decoded) <= maxPGPArmoredKeyBytes {
		return decoded, true
	}
	cleanB64 := strings.ReplaceAll(trimmed, " ", "")
	if decoded, err := base64.StdEncoding.DecodeString(cleanB64); err == nil && len(decoded) > 0 && len(decoded) <= maxPGPArmoredKeyBytes {
		return decoded, true
	}
	return nil, false
}

func queryPGPDANE(ctx context.Context, q *parsedPGPDiscoverQuery) ([]pgpDiscoverItem, *pgpDiscoverError) {
	if q.QueryType != "email" || q.Local == "" || q.Domain == "" {
		return nil, nil
	}
	sum := sha256.Sum256([]byte(strings.ToLower(q.Local)))
	qName := hex.EncodeToString(sum[:28]) + "._openpgpkey." + q.Domain
	target := pgpDiscoverDoHBase + "?name=" + url.QueryEscape(qName) + "&type=OPENPGPKEY"
	status, body, reason := pgpDiscoverFetch(ctx, target, "application/dns-json", pgpDiscoverMaxDoHBytes)
	if reason != "" {
		return nil, &pgpDiscoverError{Source: "dane", Reason: reason}
	}
	if status == http.StatusNotFound {
		return nil, nil
	}
	if status != http.StatusOK {
		return nil, &pgpDiscoverError{Source: "dane", Reason: fmt.Sprintf("http_%d", status)}
	}
	var payload struct {
		Answer []struct {
			Type int    `json:"type"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, &pgpDiscoverError{Source: "dane", Reason: "invalid_response"}
	}
	var out []pgpDiscoverItem
	for _, ans := range payload.Answer {
		if ans.Type != 61 || strings.TrimSpace(ans.Data) == "" {
			continue
		}
		decoded, ok := parseOpenPGPKeyRDataBytes(ans.Data)
		if !ok || len(decoded) == 0 || decoded[0]&0x80 == 0 {
			continue
		}
		if _, err := validatePublicKeyPackets(decoded); err != nil {
			continue
		}
		out = append(out, pgpDiscoverItem{
			Source:        "dane",
			KeyDataBase64: base64.StdEncoding.EncodeToString(decoded),
		})
	}
	return out, nil
}

func (a *App) handlePGPDiscover(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	if user == nil {
		respondError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if !a.pgpDiscoverLimiter.allow(user.ID, pgpDiscoverRateLimit, a.pgpNow()) {
		w.Header().Set("Retry-After", "60")
		respondError(w, http.StatusTooManyRequests, "too many pgp discovery requests")
		return
	}
	parsed, ok := parsePGPDiscoverQuery(r.URL.Query().Get("q"))
	if !ok {
		respondError(w, http.StatusBadRequest, "invalid pgp discovery query; expected email, fingerprint, or key id")
		return
	}
	sources := parsePGPDiscoverSources(r.URL.Query().Get("sources"))
	type sourceResult struct {
		items []pgpDiscoverItem
		err   *pgpDiscoverError
	}
	results := make([]sourceResult, len(sources))
	var wg sync.WaitGroup
	for i, src := range sources {
		wg.Add(1)
		go func(idx int, s string) {
			defer wg.Done()
			var items []pgpDiscoverItem
			var pErr *pgpDiscoverError
			switch s {
			case "wkd":
				items, pErr = queryPGPWKD(r.Context(), parsed)
			case "openpgp":
				items, pErr = queryPGPOpenPGP(r.Context(), parsed)
			case "hkp":
				items, pErr = queryPGPHKP(r.Context(), parsed)
			case "dane":
				items, pErr = queryPGPDANE(r.Context(), parsed)
			}
			results[idx] = sourceResult{items: items, err: pErr}
		}(i, src)
	}
	wg.Wait()

	items := []pgpDiscoverItem{}
	errs := []pgpDiscoverError{}
	for _, res := range results {
		items = append(items, res.items...)
		if res.err != nil {
			errs = append(errs, *res.err)
		}
	}
	respondJSON(w, http.StatusOK, map[string]any{
		"query":     parsed.Query,
		"queryType": parsed.QueryType,
		"items":     items,
		"errors":    errs,
	})
}

func pgpPostJSON(ctx context.Context, targetURL string, payload any) (int, map[string]any, string) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, "invalid_payload"
	}
	reqCtx, cancel := context.WithTimeout(ctx, pgpPublishTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, targetURL, strings.NewReader(string(raw)))
	if err != nil {
		return 0, nil, "invalid_url"
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	res, err := pgpDiscoverHTTPClient.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
			return 0, nil, "timeout"
		}
		return 0, nil, "network_error"
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, pgpPublishMaxRespBytes+1))
	if err != nil {
		return res.StatusCode, nil, "network_error"
	}
	if int64(len(body)) > pgpPublishMaxRespBytes {
		return res.StatusCode, nil, "response_too_large"
	}
	if len(body) == 0 {
		return res.StatusCode, nil, ""
	}
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		return res.StatusCode, nil, ""
	}
	return res.StatusCode, decoded, ""
}

func normalizePublishStringList(raw []string, maxLen int, lower bool) []string {
	seen := map[string]bool{}
	var out []string
	for _, entry := range raw {
		val := strings.TrimSpace(entry)
		if lower {
			val = strings.ToLower(val)
		}
		if val == "" || len(val) > 254 || seen[val] {
			continue
		}
		seen[val] = true
		out = append(out, val)
		if len(out) >= maxLen {
			break
		}
	}
	return out
}

func (a *App) handlePGPPublish(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	if user == nil {
		respondError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if !a.pgpPublishLimiter.allow(user.ID, pgpPublishRateLimit, a.pgpNow()) {
		w.Header().Set("Retry-After", "60")
		respondError(w, http.StatusTooManyRequests, "too many pgp publish requests")
		return
	}
	var req struct {
		PublicKeyArmored string   `json:"publicKeyArmored"`
		RequestVerify    *bool    `json:"requestVerify"`
		Addresses        []string `json:"addresses"`
		Locale           []string `json:"locale"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, maxPGPArmoredKeyBytes+16*1024))
	if err := dec.Decode(&req); err != nil {
		badRequest(w, errors.New("invalid JSON body"))
		return
	}
	armored := strings.TrimSpace(req.PublicKeyArmored)
	if armored == "" || strings.Contains(armored, pgpPublishPrivBegin) {
		badRequest(w, errors.New("valid armored pgp public key required (private keys are rejected)"))
		return
	}
	if err := isValidArmoredPublicKey(armored); err != nil {
		badRequest(w, err)
		return
	}

	requestVerify := true
	if req.RequestVerify != nil {
		requestVerify = *req.RequestVerify
	}
	filterAddrs := normalizePublishStringList(req.Addresses, 20, true)
	locale := normalizePublishStringList(req.Locale, 5, false)

	owned := map[string]bool{}
	if requestVerify {
		if a.db == nil {
			respondError(w, http.StatusInternalServerError, "failed to verify mailbox ownership")
			return
		}
		rows, err := a.db.QueryContext(r.Context(), `SELECT address FROM mailboxes WHERE user_id=? AND status='active'`, user.ID)
		if err != nil {
			respondError(w, http.StatusInternalServerError, "failed to verify mailbox ownership")
			return
		}
		for rows.Next() {
			var addr string
			if scanErr := rows.Scan(&addr); scanErr == nil {
				if norm := normalizeEmail(addr); norm != "" {
					owned[norm] = true
				}
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			respondError(w, http.StatusInternalServerError, "failed to verify mailbox ownership")
			return
		}
		_ = rows.Close()
		for _, addr := range filterAddrs {
			if !owned[addr] {
				respondError(w, http.StatusForbidden, "mailbox does not belong to user")
				return
			}
		}
	}

	uploadStatus, uploadJSON, reason := pgpPostJSON(r.Context(), pgpDiscoverVKSBase+"/vks/v1/upload", map[string]any{
		"keytext": armored,
	})
	if reason != "" {
		code := http.StatusBadGateway
		msg := "keyserver upload failed"
		if reason == "timeout" {
			code = http.StatusGatewayTimeout
			msg = "keyserver upload timed out"
		}
		respondError(w, code, msg)
		return
	}
	if uploadStatus < 200 || uploadStatus >= 300 {
		mapped := http.StatusBadGateway
		msg := "keyserver upload failed"
		switch uploadStatus {
		case http.StatusTooManyRequests:
			mapped = http.StatusTooManyRequests
			msg = "keyserver rate limit exceeded"
		case http.StatusServiceUnavailable:
			mapped = http.StatusServiceUnavailable
			msg = "keyserver temporarily unavailable"
		case http.StatusBadRequest, http.StatusUnprocessableEntity:
			mapped = http.StatusBadRequest
			msg = "keyserver rejected public key"
		}
		respondError(w, mapped, msg)
		return
	}

	statusMap := map[string]string{}
	if rawStatus, ok := uploadJSON["status"].(map[string]any); ok {
		for k, v := range rawStatus {
			if s, ok := v.(string); ok {
				statusMap[k] = s
			}
		}
	}
	keyFpr, _ := uploadJSON["key_fpr"].(string)
	token, _ := uploadJSON["token"].(string)
	token = strings.TrimSpace(token)

	verificationRequested := false
	requestedAddresses := []string{}
	verifyError := ""

	if requestVerify && token != "" {
		filterSet := map[string]bool{}
		for _, f := range filterAddrs {
			filterSet[f] = true
		}
		var toVerify []string
		for addr, state := range statusMap {
			lowerAddr := strings.ToLower(strings.TrimSpace(addr))
			if !owned[lowerAddr] {
				continue
			}
			if len(filterSet) > 0 && !filterSet[lowerAddr] {
				continue
			}
			if state == "unpublished" || state == "none" {
				toVerify = append(toVerify, addr)
			}
		}
		if len(toVerify) > 0 {
			verifyPayload := map[string]any{
				"token":     token,
				"addresses": toVerify,
			}
			if len(locale) > 0 {
				verifyPayload["locale"] = locale
			}
			vStatus, vJSON, vReason := pgpPostJSON(r.Context(), pgpDiscoverVKSBase+"/vks/v1/request-verify", verifyPayload)
			if vReason != "" {
				verifyError = "verification request failed"
				if vReason == "timeout" {
					verifyError = "verification request timed out"
				}
			} else if vStatus >= 200 && vStatus < 300 {
				if nextStatus, ok := vJSON["status"].(map[string]any); ok {
					for k, v := range nextStatus {
						if s, ok := v.(string); ok {
							statusMap[k] = s
						}
					}
				}
				verificationRequested = true
				requestedAddresses = toVerify
			} else if vStatus == http.StatusTooManyRequests {
				verifyError = "verification request rate limited"
			} else {
				verifyError = "verification request failed"
			}
		}
	}

	out := map[string]any{
		"keyFpr":                strings.ToUpper(keyFpr),
		"status":                statusMap,
		"verificationRequested": verificationRequested,
		"requestedAddresses":    requestedAddresses,
		"manageUrl":             pgpOpenPGPManageURL,
	}
	if verifyError != "" {
		out["verifyError"] = verifyError
	}
	respondJSON(w, http.StatusOK, out)
}
