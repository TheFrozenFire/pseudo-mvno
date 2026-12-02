package tower

import (
	"testing"
	"time"
)

func TestDeliverStopsWhenThePlaneCloses(t *testing.T) {
	d := &dataPlane{
		down: make(chan []byte),
		stop: make(chan struct{}),
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		send(d.down, []byte("x"), d.stop)
	}()
	d.halt()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("downlink delivery did not stop")
	}
}
