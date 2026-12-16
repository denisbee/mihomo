package provider

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// CDN-fronted transports with TLS (not Reality), the kind a censored network often can't reach
const cdnExpr = `(.network == "ws" or .network == "grpc" or .network == "httpupgrade") and (.tls or .type == "trojan") and (has("reality-opts") | not)`

const uriList = `vless://11111111-1111-1111-1111-111111111111@cdn.example.com:443?type=ws&security=tls&path=%2F&host=cdn.example.com#cdn-ws
vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?type=grpc&security=reality&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&sid=01&sni=www.example.com&serviceName=x#reality-grpc
vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?type=tcp&security=reality&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&sid=01&sni=www.example.com#reality-tcp
vless://11111111-1111-1111-1111-111111111111@198.51.100.3:80?type=ws&security=none&path=%2F#plain-ws
trojan://password@cdn.example.com:443?type=ws&path=%2F&sni=cdn.example.com#trojan-ws
trojan://password@198.51.100.2:443?sni=www.example.com#trojan-tcp
`

func TestExcludeExprParser(t *testing.T) {
	expr, err := NewExcludeExpr(cdnExpr)
	require.NoError(t, err)

	parser, err := NewProxiesParser("test", nil, "", "", "", []ExcludeExpr{expr}, "", overrideSchema{}, "")
	require.NoError(t, err)
	proxies, err := parser([]byte(uriList))
	require.NoError(t, err)

	var names []string
	for _, p := range proxies {
		names = append(names, p.Name())
	}
	assert.ElementsMatch(t, []string{"reality-grpc", "reality-tcp", "plain-ws", "trojan-tcp"}, names)
}

func TestExcludeExprSyntax(t *testing.T) {
	for _, bad := range []string{"", "  ", `.network ==`, `.a = 1`, `.a |= 1`, `.tls |`} {
		_, err := NewExcludeExpr(bad)
		assert.Error(t, err, bad)
	}

	expr, err := NewExcludeExpr(`.tls`)
	require.NoError(t, err)
	for mapping, want := range map[string]bool{"true": true, "false": false, "absent": false} {
		m := map[string]any{"name": "x"}
		if mapping != "absent" {
			m["tls"] = mapping == "true"
		}
		got, err := expr.Match(m)
		require.NoError(t, err)
		assert.Equal(t, want, got, mapping)
	}

	var e ExcludeExpr
	require.NoError(t, e.UnmarshalText([]byte(`.type == "vmess"`)))
	assert.Equal(t, `.type == "vmess"`, e.String())
	assert.True(t, strings.HasPrefix(cdnExpr, "(.network"))
}
