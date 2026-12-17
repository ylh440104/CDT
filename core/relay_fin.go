package cdt

import (
	"io"
	"time"
)

type closeWriter interface{ CloseWrite() error }
type halfCloseStream interface{ HalfCloseDone() <-chan struct{} }

func bridgeHalfClose(a, b io.ReadWriteCloser) bool {
	return bridgeHalfCloseWithGrace(a, b, finGrace)
}

func bridgeHalfCloseWithGrace(a, b io.ReadWriteCloser, grace time.Duration) bool {
	aw, aok := a.(closeWriter)
	bw, bok := b.(closeWriter)
	if !aok || !bok {
		return false
	}
	var streamDone <-chan struct{}
	streamIsA := false
	if st, ok := a.(halfCloseStream); ok {
		streamDone = st.HalfCloseDone()
		streamIsA = streamDone != nil
	}
	if streamDone == nil {
		if st, ok := b.(halfCloseStream); ok {
			streamDone = st.HalfCloseDone()
		}
	}
	if streamDone == nil {
		return false
	}

	type copyResult struct {
		fromA bool
		err   error
	}
	results := make(chan copyResult, 2)
	copyPeer := func(dst io.Writer, src io.Reader, cw closeWriter, fromA bool) {
		var err error
		if retained, ok := src.(interface {
			CopyTo(io.Writer) (int64, error)
		}); ok {
			_, err = retained.CopyTo(dst)
		} else if retained, ok := dst.(interface {
			CopyFrom(io.Reader) (int64, error)
		}); ok {
			_, err = retained.CopyFrom(src)
		} else {
			_, err = io.Copy(dst, src)
		}
		if err == nil {
			err = cw.CloseWrite()
		}
		results <- copyResult{fromA: fromA, err: err}
	}
	go copyPeer(a, b, aw, false)
	go copyPeer(b, a, bw, true)

	pending := 2
	streamDrained, aborted := false, false
	var drainDeadline <-chan time.Time
	for pending > 0 {
		select {
		case result := <-results:
			pending--
			if result.fromA == streamIsA {
				streamDrained = true
			}
			if result.err != nil || (aborted && streamDrained) {
				goto closeBoth
			}
		case <-streamDone:
			// A socket may be blocked writing retained data or waiting for
			// input even after its carrier is lost. Allow already accepted
			// bytes to drain, but never hold the bridge open indefinitely.
			streamDone, aborted = nil, true
			if streamDrained {
				goto closeBoth
			}
			timer := time.NewTimer(grace)
			defer timer.Stop()
			drainDeadline = timer.C
		case <-drainDeadline:
			goto closeBoth
		}
	}
closeBoth:
	a.Close()
	b.Close()
	for ; pending > 0; pending-- {
		<-results
	}
	return true
}
