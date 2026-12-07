package connection_test

import (
	"bytes"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"

	"github.com/apoxy-dev/apoxy/pkg/tunnel/connection"
)

type MockConnection struct {
	mock.Mock
	closed atomic.Bool
}

func (m *MockConnection) ReadPacket(p []byte) (int, error) {
	if m.closed.Load() {
		return 0, net.ErrClosed
	}

	args := m.Called(bytes.Clone(p))
	n := args.Int(0)
	copy(p, args.Get(1).([]byte))
	return n, args.Error(2)
}

func (m *MockConnection) WritePacket(p []byte) ([]byte, error) {
	args := m.Called(bytes.Clone(p))
	return args.Get(0).([]byte), args.Error(1)
}

func (m *MockConnection) Close() error {
	m.closed.Store(true)
	return m.Called().Error(0)
}

// closeAtEnd closes mux at the end of the test, so that the readers of its
// mock connections stop.
func closeAtEnd(t *testing.T, mux interface{ Close() error }, conns ...*MockConnection) {
	for _, c := range conns {
		c.On("Close").Return(nil).Maybe()
	}
	t.Cleanup(func() { _ = mux.Close() })
}

func TestMuxedConnection(t *testing.T) {
	t.Run("Add and Remove Connection", func(t *testing.T) {
		mux := connection.NewDstMuxedConn()
		mockConn := new(MockConnection)
		mockConn.On("ReadPacket", mock.Anything).Return(0, []byte{}, nil).Maybe()
		mockConn.On("Close").Return(nil).Once()

		prefix := netip.MustParsePrefix("2001:db8::/96")
		mux.Add(prefix, mockConn)
		// Del does not close the connection, so close it at the end.
		t.Cleanup(func() { _ = mockConn.Close() })
		err := mux.Del(prefix)
		assert.NoError(t, err)

		// Try removing again should fail
		err = mux.Del(prefix)
		assert.Error(t, err)
	})

	t.Run("Remove Connection - Invalid Prefix", func(t *testing.T) {
		mux := connection.NewDstMuxedConn()
		prefix := netip.MustParsePrefix("192.0.2.0/24")
		err := mux.Del(prefix)
		assert.Error(t, err)
	})

	t.Run("WritePacket - Success", func(t *testing.T) {
		mux := connection.NewDstMuxedConn()
		mockConn := new(MockConnection)
		mockConn.On("ReadPacket", mock.Anything).Return(0, []byte{}, nil).Maybe()
		closeAtEnd(t, mux, mockConn)

		prefix := netip.MustParsePrefix("2001:db8::/96")
		mux.Add(prefix, mockConn)

		pkt := make([]byte, 40)
		pkt[0] = 0x60 // IPv6
		copy(pkt[24:40], netip.MustParseAddr("2001:db8::1").AsSlice())

		// Writes are asynchronous: the muxer enqueues a copy and returns
		// immediately. Signal when the sender goroutine invokes WritePacket
		// on the underlying conn so we can assert it deterministically.
		done := make(chan struct{})
		mockConn.On("WritePacket", mock.Anything).Return([]byte(nil), nil).
			Once().Run(func(mock.Arguments) { close(done) })

		resp, err := mux.WritePacket(pkt)
		assert.NoError(t, err)
		assert.Nil(t, resp)
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("async sender did not call underlying WritePacket within 1s")
		}
		mockConn.AssertExpectations(t)
	})

	t.Run("WritePacket - No Connection Found", func(t *testing.T) {
		mux := connection.NewDstMuxedConn()

		pkt := make([]byte, 40)
		pkt[0] = 0x60
		copy(pkt[24:40], netip.MustParseAddr("2001:db8::1").AsSlice())

		// writeToConn logs and drops when no conn matches; WritePacket
		// surfaces no error — packet is simply counted as a sent error
		// metric and never delivered.
		resp, err := mux.WritePacket(pkt)
		assert.NoError(t, err)
		assert.Nil(t, resp)
	})

	t.Run("ReadPacket - Success", func(t *testing.T) {
		mux := connection.NewDstMuxedConn()
		mockConn := new(MockConnection)

		expected := []byte("hello")
		mockConn.On("ReadPacket", mock.Anything).Return(len(expected), expected, nil)
		closeAtEnd(t, mux, mockConn)

		prefix := netip.MustParsePrefix("2001:db8::/96")
		mux.Add(prefix, mockConn)

		time.Sleep(10 * time.Millisecond) // let goroutine read once

		buf := make([]byte, 1500)
		n, err := mux.ReadPacket(buf)
		assert.NoError(t, err)
		assert.Equal(t, len(expected), n)
		assert.Equal(t, expected, buf[:n])
		mockConn.AssertExpectations(t)
	})

	t.Run("ReadPacket - Closed Channel", func(t *testing.T) {
		mux := connection.NewDstMuxedConn()
		_ = mux.Close()

		buf := make([]byte, 1500)
		_, err := mux.ReadPacket(buf)

		assert.ErrorIs(t, err, net.ErrClosed)
	})

	t.Run("Close - All Connections", func(t *testing.T) {
		mux := connection.NewDstMuxedConn()
		mockConn := new(MockConnection)
		mockConn.On("ReadPacket", mock.Anything).Return(0, []byte{}, nil).Maybe()
		mockConn.On("Close").Return(nil).Once()

		prefix := netip.MustParsePrefix("2001:db8::/96")
		mux.Add(prefix, mockConn)

		err := mux.Close()
		assert.NoError(t, err)
		mockConn.AssertExpectations(t)
	})
}

func TestSrcMuxedConnection(t *testing.T) {
	t.Run("WritePacket - Success with IPv6", func(t *testing.T) {
		mux := connection.NewSrcMuxedConn()
		mockConn := new(MockConnection)
		mockConn.On("ReadPacket", mock.Anything).Return(0, []byte{}, nil).Maybe()
		closeAtEnd(t, mux, mockConn)

		prefix := netip.MustParsePrefix("2001:db8::/96")
		mux.Add(prefix, mockConn)

		pkt := make([]byte, 40)
		pkt[0] = 0x60                                                 // IPv6
		copy(pkt[8:24], netip.MustParseAddr("2001:db8::1").AsSlice()) // Source address

		done := make(chan struct{})
		mockConn.On("WritePacket", mock.Anything).Return([]byte(nil), nil).
			Once().Run(func(mock.Arguments) { close(done) })

		resp, err := mux.WritePacket(pkt)
		assert.NoError(t, err)
		assert.Nil(t, resp)
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("async sender did not call underlying WritePacket within 1s")
		}
		mockConn.AssertExpectations(t)
	})

	t.Run("WritePacket - Success with IPv4", func(t *testing.T) {
		mux := connection.NewSrcMuxedConn()
		mockConn := new(MockConnection)
		mockConn.On("ReadPacket", mock.Anything).Return(0, []byte{}, nil).Maybe()
		closeAtEnd(t, mux, mockConn)

		prefix := netip.MustParsePrefix("192.0.2.0/24")
		mux.Add(prefix, mockConn)

		pkt := make([]byte, 20)
		pkt[0] = 0x45                                                // IPv4
		copy(pkt[12:16], netip.MustParseAddr("192.0.2.1").AsSlice()) // Source address

		done := make(chan struct{})
		mockConn.On("WritePacket", mock.Anything).Return([]byte(nil), nil).
			Once().Run(func(mock.Arguments) { close(done) })

		resp, err := mux.WritePacket(pkt)
		assert.NoError(t, err)
		assert.Nil(t, resp)
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("async sender did not call underlying WritePacket within 1s")
		}
		mockConn.AssertExpectations(t)
	})

	t.Run("WritePacket - No Connection Found", func(t *testing.T) {
		mux := connection.NewSrcMuxedConn()

		pkt := make([]byte, 40)
		pkt[0] = 0x60
		copy(pkt[8:24], netip.MustParseAddr("2001:db8::1").AsSlice())

		// writeToConn logs and drops when no conn matches; WritePacket
		// surfaces no error — the packet is just counted as a sent error
		// metric and never delivered.
		resp, err := mux.WritePacket(pkt)
		assert.NoError(t, err)
		assert.Nil(t, resp)
	})

	t.Run("WritePacket - Invalid Packet", func(t *testing.T) {
		mux := connection.NewSrcMuxedConn()

		// Too short IPv6 packet
		pkt := make([]byte, 10)
		pkt[0] = 0x60

		resp, err := mux.WritePacket(pkt)
		assert.Nil(t, resp)
		assert.ErrorContains(t, err, "IPv6 packet too short")

		// Too short IPv4 packet
		pkt = make([]byte, 10)
		pkt[0] = 0x45

		resp, err = mux.WritePacket(pkt)
		assert.Nil(t, resp)
		assert.ErrorContains(t, err, "IPv4 packet too short")

		// Unknown packet type
		pkt = make([]byte, 20)
		pkt[0] = 0x00

		resp, err = mux.WritePacket(pkt)
		assert.Nil(t, resp)
		assert.ErrorContains(t, err, "unknown packet type")
	})
}
