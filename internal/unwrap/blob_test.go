package unwrap

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"testing"
)

// branchyBlob is the check as it was before it took constant time: the reference the constant-time one must
// agree with on every input.
func branchyBlob(b []byte) bool {
	if len(b) < 12 || len(b) > blobSize || b[0] != 0x08 || b[1] != 0x02 || b[2] != 0 || b[3] != 0 {
		return false
	}
	alg, size := binary.LittleEndian.Uint32(b[4:8]), binary.LittleEndian.Uint32(b[8:12])
	want := uint32(0)
	for _, k := range keyLengths {
		if k.alg == alg {
			want = k.size
		}
	}
	if want == 0 || size != want || len(b) < 12+int(want) {
		return false
	}
	for _, c := range b[12+want:] {
		if c != 0 {
			return false
		}
	}
	return true
}

// the constant-time check answers as the branchy one: every algorithm and length, every byte flipped, and
// random blobs near a valid one
func TestPlaintextKeyBlobConstantTime(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	var cases [][]byte
	for _, k := range keyLengths {
		for n := 0; n <= blobSize+1; n++ {
			b := make([]byte, n)
			if n >= 12 {
				copy(b, []byte{0x08, 0x02, 0, 0})
				binary.LittleEndian.PutUint32(b[4:8], k.alg)
				binary.LittleEndian.PutUint32(b[8:12], k.size)
				for i := 12; i < n && i < 12+int(k.size); i++ {
					b[i] = byte(r.IntN(255) + 1)
				}
			}
			cases = append(cases, b)
			for i := range b {
				flipped := bytes.Clone(b)
				flipped[i] ^= byte(r.IntN(255) + 1)
				cases = append(cases, flipped)
			}
		}
	}
	for range 200000 {
		b := make([]byte, r.IntN(blobSize+3))
		for i := range b {
			b[i] = byte(r.IntN(256))
		}
		if len(b) >= 12 && r.IntN(2) == 0 { // near a valid header, so the later checks are reached
			k := keyLengths[r.IntN(len(keyLengths))]
			copy(b, []byte{0x08, 0x02, 0, 0})
			binary.LittleEndian.PutUint32(b[4:8], k.alg)
			binary.LittleEndian.PutUint32(b[8:12], k.size)
			if r.IntN(2) == 0 {
				clear(b[min(len(b), 12+int(k.size)):])
			}
		}
		cases = append(cases, b)
	}
	valid := 0
	for _, b := range cases {
		got, want := plaintextKeyBlob(b), branchyBlob(b)
		if got != want {
			t.Fatalf("%x: %v, the reference %v", b, got, want)
		}
		if got {
			valid++
		}
	}
	if valid == 0 {
		t.Fatal("no valid blob among the cases")
	}
}
