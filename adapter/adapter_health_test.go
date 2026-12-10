package adapter

import (
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/queue"
	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCarryOverHealth(t *testing.T) {
	const url = "https://www.gstatic.com/generate_204"
	node := func(name, server string) *Proxy {
		h, err := outbound.NewHttp(outbound.HttpOption{Name: name, Server: server, Port: 443})
		require.NoError(t, err)
		return NewProxy(h)
	}

	old := node("a", "192.0.2.1")
	old.alive.Store(false)
	old.history.Put(C.DelayHistory{Time: time.Now()})
	state := &internalProxyState{history: queue.New[C.DelayHistory](defaultHistoriesNum)}
	state.alive.Store(true)
	state.history.Put(C.DelayHistory{Time: time.Now(), Delay: 120})
	old.extra.Store(url, state)

	same, moved := node("a", "192.0.2.1"), node("a", "192.0.2.2")
	CarryOverHealth([]C.Proxy{old}, []C.Proxy{same})
	CarryOverHealth([]C.Proxy{old}, []C.Proxy{moved})

	assert.True(t, same.AliveForTestUrl(url))
	assert.Equal(t, uint16(120), same.LastDelayForTestUrl(url))
	assert.False(t, same.AliveForTestUrl("https://other.example/"))
	assert.Len(t, same.DelayHistory(), 1)

	// same name, other server: a different node, stays untested
	assert.True(t, moved.AliveForTestUrl(url))
	assert.Equal(t, uint16(0xffff), moved.LastDelayForTestUrl(url))
	assert.Empty(t, moved.DelayHistory())
}
