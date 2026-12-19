package crypto

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math/bits"
)

const (
	chaChaKeySize   = 32
	chaChaNonceSize = 12
	polyTagSize     = 16
)

var errChaChaOpen = errors.New("chacha20poly1305: message authentication failed")

// chacha20Poly1305 implements cipher.AEAD per RFC 8439 using zero external dependencies
// and constant-time, zero-allocation Poly1305 arithmetic.
type chacha20Poly1305 struct {
	key [chaChaKeySize]byte
}

// NewChaCha20Poly1305 returns a ChaCha20-Poly1305 AEAD that uses the given 256-bit key.
func NewChaCha20Poly1305(key []byte) (cipher.AEAD, error) {
	if len(key) != chaChaKeySize {
		return nil, errors.New("chacha20poly1305: bad key length")
	}
	var c chacha20Poly1305
	copy(c.key[:], key)
	return &c, nil
}

func (c *chacha20Poly1305) NonceSize() int { return chaChaNonceSize }
func (c *chacha20Poly1305) Overhead() int  { return polyTagSize }

func (c *chacha20Poly1305) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != chaChaNonceSize {
		panic("chacha20poly1305: bad nonce length")
	}

	var polyKey [32]byte
	var block0 [64]byte
	chaCha20Block(&c.key, 0, nonce, &block0)
	copy(polyKey[:], block0[:32])

	ret, out := sliceForAppend(dst, len(plaintext)+polyTagSize)
	ciphertext := out[:len(plaintext)]
	tag := out[len(plaintext):]

	chaCha20XOR(&c.key, 1, nonce, ciphertext, plaintext)
	poly1305Tag(&polyKey, additionalData, ciphertext, tag)
	clear(polyKey[:])
	clear(block0[:])
	return ret
}

func (c *chacha20Poly1305) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != chaChaNonceSize {
		panic("chacha20poly1305: bad nonce length")
	}
	if len(ciphertext) < polyTagSize {
		return nil, errChaChaOpen
	}

	ct := ciphertext[:len(ciphertext)-polyTagSize]
	tag := ciphertext[len(ciphertext)-polyTagSize:]

	var polyKey [32]byte
	var block0 [64]byte
	chaCha20Block(&c.key, 0, nonce, &block0)
	copy(polyKey[:], block0[:32])

	var expectedTag [polyTagSize]byte
	poly1305Tag(&polyKey, additionalData, ct, expectedTag[:])
	clear(polyKey[:])
	clear(block0[:])

	if subtle.ConstantTimeCompare(tag, expectedTag[:]) != 1 {
		return nil, errChaChaOpen
	}

	ret, out := sliceForAppend(dst, len(ct))
	chaCha20XOR(&c.key, 1, nonce, out, ct)
	return ret, nil
}

func sliceForAppend(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	tail = head[len(in):]
	return head, tail
}

func quarterRound(s *[16]uint32, a, b, c, d int) {
	s[a] += s[b]
	s[d] = bits.RotateLeft32(s[d]^s[a], 16)
	s[c] += s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], 12)
	s[a] += s[b]
	s[d] = bits.RotateLeft32(s[d]^s[a], 8)
	s[c] += s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], 7)
}

func chaCha20Block(key *[32]byte, counter uint32, nonce []byte, out *[64]byte) {
	var init [16]uint32
	init[0] = 0x61707865
	init[1] = 0x3320646e
	init[2] = 0x79622d32
	init[3] = 0x6b206574
	for i := 0; i < 8; i++ {
		init[4+i] = binary.LittleEndian.Uint32(key[i*4 : i*4+4])
	}
	init[12] = counter
	init[13] = binary.LittleEndian.Uint32(nonce[0:4])
	init[14] = binary.LittleEndian.Uint32(nonce[4:8])
	init[15] = binary.LittleEndian.Uint32(nonce[8:12])

	state := init
	for i := 0; i < 10; i++ {
		quarterRound(&state, 0, 4, 8, 12)
		quarterRound(&state, 1, 5, 9, 13)
		quarterRound(&state, 2, 6, 10, 14)
		quarterRound(&state, 3, 7, 11, 15)
		quarterRound(&state, 0, 5, 10, 15)
		quarterRound(&state, 1, 6, 11, 12)
		quarterRound(&state, 2, 7, 8, 13)
		quarterRound(&state, 3, 4, 9, 14)
	}

	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(out[i*4:i*4+4], state[i]+init[i])
	}
}

func chaCha20XOR(key *[32]byte, counter uint32, nonce, dst, src []byte) {
	var block [64]byte
	for len(src) > 0 {
		chaCha20Block(key, counter, nonce, &block)
		counter++
		n := len(src)
		if n > 64 {
			n = 64
		}
		for i := 0; i < n; i++ {
			dst[i] = src[i] ^ block[i]
		}
		src = src[n:]
		dst = dst[n:]
	}
	clear(block[:])
}

// Constant-time Poly1305 using 26-bit limbs (poly1305-donna) with zero heap allocations.
type poly1305State struct {
	r0, r1, r2, r3, r4 uint64
	s1, s2, s3, s4     uint64
	h0, h1, h2, h3, h4 uint64
	pad0, pad1         uint64
}

func (st *poly1305State) init(otk *[32]byte) {
	t0 := binary.LittleEndian.Uint32(otk[0:4])
	t1 := binary.LittleEndian.Uint32(otk[4:8])
	t2 := binary.LittleEndian.Uint32(otk[8:12])
	t3 := binary.LittleEndian.Uint32(otk[12:16])

	// Clamp r per RFC 8439
	st.r0 = uint64(t0) & 0x03ffffff
	st.r1 = uint64((t0>>26)|(t1<<6)) & 0x03ffff03
	st.r2 = uint64((t1>>20)|(t2<<12)) & 0x03ffc0ff
	st.r3 = uint64((t2>>14)|(t3<<18)) & 0x03f03fff
	st.r4 = uint64(t3>>8) & 0x000fffff

	st.s1 = st.r1 * 5
	st.s2 = st.r2 * 5
	st.s3 = st.r3 * 5
	st.s4 = st.r4 * 5

	st.pad0 = binary.LittleEndian.Uint64(otk[16:24])
	st.pad1 = binary.LittleEndian.Uint64(otk[24:32])
}

func (st *poly1305State) block(b []byte, hibit uint64) {
	t0 := binary.LittleEndian.Uint32(b[0:4])
	t1 := binary.LittleEndian.Uint32(b[4:8])
	t2 := binary.LittleEndian.Uint32(b[8:12])
	t3 := binary.LittleEndian.Uint32(b[12:16])

	st.h0 += uint64(t0) & 0x03ffffff
	st.h1 += uint64((t0>>26)|(t1<<6)) & 0x03ffffff
	st.h2 += uint64((t1>>20)|(t2<<12)) & 0x03ffffff
	st.h3 += uint64((t2>>14)|(t3<<18)) & 0x03ffffff
	st.h4 += uint64(t3>>8) | (hibit << 24)

	d0 := st.h0*st.r0 + st.h1*st.s4 + st.h2*st.s3 + st.h3*st.s2 + st.h4*st.s1
	d1 := st.h0*st.r1 + st.h1*st.r0 + st.h2*st.s4 + st.h3*st.s3 + st.h4*st.s2
	d2 := st.h0*st.r2 + st.h1*st.r1 + st.h2*st.r0 + st.h3*st.s4 + st.h4*st.s3
	d3 := st.h0*st.r3 + st.h1*st.r2 + st.h2*st.r1 + st.h3*st.r0 + st.h4*st.s4
	d4 := st.h0*st.r4 + st.h1*st.r3 + st.h2*st.r2 + st.h3*st.r1 + st.h4*st.r0

	c := d0 >> 26
	st.h0 = d0 & 0x03ffffff
	d1 += c
	c = d1 >> 26
	st.h1 = d1 & 0x03ffffff
	d2 += c
	c = d2 >> 26
	st.h2 = d2 & 0x03ffffff
	d3 += c
	c = d3 >> 26
	st.h3 = d3 & 0x03ffffff
	d4 += c
	c = d4 >> 26
	st.h4 = d4 & 0x03ffffff
	st.h0 += c * 5
	c = st.h0 >> 26
	st.h0 &= 0x03ffffff
	st.h1 += c
}

func (st *poly1305State) finish(tagOut []byte) {
	c := st.h1 >> 26
	st.h1 &= 0x03ffffff
	st.h2 += c
	c = st.h2 >> 26
	st.h2 &= 0x03ffffff
	st.h3 += c
	c = st.h3 >> 26
	st.h3 &= 0x03ffffff
	st.h4 += c
	c = st.h4 >> 26
	st.h4 &= 0x03ffffff
	st.h0 += c * 5
	c = st.h0 >> 26
	st.h0 &= 0x03ffffff
	st.h1 += c

	// Compute h - p = h + 5 - 2^130
	g0 := st.h0 + 5
	c = g0 >> 26
	g0 &= 0x03ffffff
	g1 := st.h1 + c
	c = g1 >> 26
	g1 &= 0x03ffffff
	g2 := st.h2 + c
	c = g2 >> 26
	g2 &= 0x03ffffff
	g3 := st.h3 + c
	c = g3 >> 26
	g3 &= 0x03ffffff
	g4 := st.h4 + c - (1 << 26)

	// Constant-time select h if g4 bit 63 == 1 (borrow), else g
	mask := (g4 >> 63) - 1
	g0 &= mask
	g1 &= mask
	g2 &= mask
	g3 &= mask
	g4 &= mask
	mask = ^mask
	st.h0 = (st.h0 & mask) | g0
	st.h1 = (st.h1 & mask) | g1
	st.h2 = (st.h2 & mask) | g2
	st.h3 = (st.h3 & mask) | g3
	st.h4 = (st.h4 & mask) | g4

	// Reassemble 128-bit h
	f0 := uint32(st.h0 | (st.h1 << 26))
	f1 := uint32((st.h1 >> 6) | (st.h2 << 20))
	f2 := uint32((st.h2 >> 12) | (st.h3 << 14))
	f3 := uint32((st.h3 >> 18) | (st.h4 << 8))

	lo := uint64(f0) | (uint64(f1) << 32)
	hi := uint64(f2) | (uint64(f3) << 32)

	var sumLo, carry uint64
	sumLo, carry = bits.Add64(lo, st.pad0, 0)
	sumHi, _ := bits.Add64(hi, st.pad1, carry)

	binary.LittleEndian.PutUint64(tagOut[0:8], sumLo)
	binary.LittleEndian.PutUint64(tagOut[8:16], sumHi)
}

func poly1305Tag(otk *[32]byte, aad, ct, tagOut []byte) {
	var st poly1305State
	st.init(otk)

	processPadded16 := func(data []byte) {
		for len(data) >= 16 {
			st.block(data[:16], 1)
			data = data[16:]
		}
		if len(data) > 0 {
			var pad [16]byte
			copy(pad[:], data)
			st.block(pad[:], 1)
		}
	}

	processPadded16(aad)
	processPadded16(ct)

	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[0:8], uint64(len(aad)))
	binary.LittleEndian.PutUint64(lens[8:16], uint64(len(ct)))
	st.block(lens[:], 1)

	st.finish(tagOut)
}
