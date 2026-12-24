package proxy

import "sync"

// copyBufferSize matches the buffer httputil.ReverseProxy allocates for
// each response body when it has no pool.
const copyBufferSize = 32 << 10

// bufferPool recycles response copy buffers. Without it every proxied
// response allocates 32 KiB, most of the garbage on the proxy path, and
// the collector then competes with requests for CPU.
type bufferPool struct{ pool sync.Pool }

func newBufferPool() *bufferPool {
	return &bufferPool{pool: sync.Pool{New: func() any { return new([copyBufferSize]byte) }}}
}

// Get implements httputil.BufferPool.
func (b *bufferPool) Get() []byte { return b.pool.Get().(*[copyBufferSize]byte)[:] }

// Put implements httputil.BufferPool.
func (b *bufferPool) Put(buf []byte) {
	if len(buf) == copyBufferSize {
		b.pool.Put((*[copyBufferSize]byte)(buf))
	}
}

// copyBuffers is shared by every upstream, and survives reloads.
var copyBuffers = newBufferPool()
