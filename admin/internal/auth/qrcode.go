package auth

import (
	"errors"
	"fmt"
	"strings"
)

// qrVersionSpec defines ISO/IEC 18004 parameters for EC Level L (Versions 1..10).
type qrVersionSpec struct {
	version       int
	size          int
	totalData     int
	ecPerBlock    int
	g1Blocks      int
	g1Data        int
	g2Blocks      int
	g2Data        int
	remainderBits int
	alignment     []int
}

// ISO/IEC 18004 Table 7, Table 9, Table 1, and Annex E (EC Level L).
var qrSpecsL = []qrVersionSpec{
	{version: 1, size: 21, totalData: 19, ecPerBlock: 7, g1Blocks: 1, g1Data: 19, remainderBits: 0, alignment: nil},
	{version: 2, size: 25, totalData: 34, ecPerBlock: 10, g1Blocks: 1, g1Data: 34, remainderBits: 7, alignment: []int{6, 18}},
	{version: 3, size: 29, totalData: 55, ecPerBlock: 15, g1Blocks: 1, g1Data: 55, remainderBits: 7, alignment: []int{6, 22}},
	{version: 4, size: 33, totalData: 80, ecPerBlock: 20, g1Blocks: 1, g1Data: 80, remainderBits: 7, alignment: []int{6, 26}},
	{version: 5, size: 37, totalData: 108, ecPerBlock: 26, g1Blocks: 1, g1Data: 108, remainderBits: 7, alignment: []int{6, 30}},
	{version: 6, size: 41, totalData: 136, ecPerBlock: 18, g1Blocks: 2, g1Data: 68, remainderBits: 7, alignment: []int{6, 34}},
	{version: 7, size: 45, totalData: 156, ecPerBlock: 20, g1Blocks: 2, g1Data: 78, remainderBits: 3, alignment: []int{6, 22, 38}},
	{version: 8, size: 49, totalData: 194, ecPerBlock: 24, g1Blocks: 2, g1Data: 97, remainderBits: 3, alignment: []int{6, 24, 42}},
	{version: 9, size: 53, totalData: 232, ecPerBlock: 30, g1Blocks: 2, g1Data: 116, remainderBits: 3, alignment: []int{6, 26, 46}},
	{version: 10, size: 57, totalData: 274, ecPerBlock: 18, g1Blocks: 2, g1Data: 68, g2Blocks: 2, g2Data: 69, remainderBits: 3, alignment: []int{6, 28, 50}},
}

const (
	qrQuietZone      = 4
	qrFormatECLevelL = 0b01
	qrFormatMask     = 0x5412
	qrFormatGen      = 0x537
	qrVersionGen     = 0x1F25
)

var (
	gfExp [512]byte
	gfLog [256]byte
)

func init() {
	// GF(256) with primitive polynomial 0x11D (x^8 + x^4 + x^3 + x^2 + 1).
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11D
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func rsGeneratorPoly(degree int) []byte {
	g := []byte{1}
	for i := 0; i < degree; i++ {
		next := make([]byte, len(g)+1)
		alpha := gfExp[i]
		for j, coef := range g {
			next[j] ^= coef
			next[j+1] ^= gfMul(coef, alpha)
		}
		g = next
	}
	return g
}

func rsRemainder(data []byte, ecLen int) []byte {
	gen := rsGeneratorPoly(ecLen)
	rem := make([]byte, ecLen)
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[ecLen-1] = 0
		if factor != 0 {
			for j := 0; j < ecLen; j++ {
				rem[j] ^= gfMul(gen[j+1], factor)
			}
		}
	}
	return rem
}

type bitBuffer struct {
	bits []bool
}

func (b *bitBuffer) appendBits(val uint32, n int) {
	for i := n - 1; i >= 0; i-- {
		b.bits = append(b.bits, (val>>uint(i))&1 == 1)
	}
}

func (b *bitBuffer) bytes() []byte {
	out := make([]byte, (len(b.bits)+7)/8)
	for i, bit := range b.bits {
		if bit {
			out[i/8] |= 1 << uint(7-(i%8))
		}
	}
	return out
}

func selectQRSpec(payloadLen int) (qrVersionSpec, error) {
	if payloadLen <= 0 {
		return qrVersionSpec{}, errors.New("QR payload must not be empty")
	}
	for _, spec := range qrSpecsL {
		countBits := 8
		if spec.version >= 10 {
			countBits = 16
		}
		neededBits := 4 + countBits + payloadLen*8
		if neededBits <= spec.totalData*8 {
			return spec, nil
		}
	}
	return qrVersionSpec{}, fmt.Errorf("QR payload length %d exceeds Version 10-L capacity (271 bytes)", payloadLen)
}

func encodeQRDataCodewords(payload []byte, spec qrVersionSpec) []byte {
	var bb bitBuffer
	bb.appendBits(0b0100, 4) // Byte mode indicator.
	countBits := 8
	if spec.version >= 10 {
		countBits = 16
	}
	bb.appendBits(uint32(len(payload)&0xFFFF), countBits) //nolint:gosec // G115: payload length is bounded to 1..271 bytes by selectQRSpec
	for _, ch := range payload {
		bb.appendBits(uint32(ch), 8)
	}
	capBits := spec.totalData * 8
	term := capBits - len(bb.bits)
	if term > 4 {
		term = 4
	}
	bb.appendBits(0, term)
	for len(bb.bits)%8 != 0 {
		bb.bits = append(bb.bits, false)
	}
	data := bb.bytes()
	pad := []byte{0xEC, 0x11}
	for i := 0; len(data) < spec.totalData; i++ {
		data = append(data, pad[i%2])
	}
	return data
}

func interleaveQRCodewords(data []byte, spec qrVersionSpec) []byte {
	totalBlocks := spec.g1Blocks + spec.g2Blocks
	dataBlocks := make([][]byte, totalBlocks)
	ecBlocks := make([][]byte, totalBlocks)
	offset := 0
	maxDataLen := spec.g1Data
	if spec.g2Blocks > 0 && spec.g2Data > maxDataLen {
		maxDataLen = spec.g2Data
	}
	for i := 0; i < totalBlocks; i++ {
		sz := spec.g1Data
		if i >= spec.g1Blocks {
			sz = spec.g2Data
		}
		blk := make([]byte, sz)
		copy(blk, data[offset:offset+sz])
		offset += sz
		dataBlocks[i] = blk
		ecBlocks[i] = rsRemainder(blk, spec.ecPerBlock)
	}
	out := make([]byte, 0, spec.totalData+totalBlocks*spec.ecPerBlock)
	for col := 0; col < maxDataLen; col++ {
		for b := 0; b < totalBlocks; b++ {
			if col < len(dataBlocks[b]) {
				out = append(out, dataBlocks[b][col])
			}
		}
	}
	for col := 0; col < spec.ecPerBlock; col++ {
		for b := 0; b < totalBlocks; b++ {
			out = append(out, ecBlocks[b][col])
		}
	}
	return out
}

type qrMatrix struct {
	size     int
	modules  [][]bool
	reserved [][]bool
}

func newQRMatrix(size int) *qrMatrix {
	mods := make([][]bool, size)
	res := make([][]bool, size)
	for i := 0; i < size; i++ {
		mods[i] = make([]bool, size)
		res[i] = make([]bool, size)
	}
	return &qrMatrix{size: size, modules: mods, reserved: res}
}

func (q *qrMatrix) setFunc(r, c int, dark bool) {
	if r < 0 || r >= q.size || c < 0 || c >= q.size {
		return
	}
	q.modules[r][c] = dark
	q.reserved[r][c] = true
}

func (q *qrMatrix) drawFinder(top, left int) {
	for dr := -1; dr <= 7; dr++ {
		for dc := -1; dc <= 7; dc++ {
			r, c := top+dr, left+dc
			if r < 0 || r >= q.size || c < 0 || c >= q.size {
				continue
			}
			dark := false
			if dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6 {
				if dr == 0 || dr == 6 || dc == 0 || dc == 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4) {
					dark = true
				}
			}
			q.setFunc(r, c, dark)
		}
	}
}

func (q *qrMatrix) drawAlignment(cr, cc int) {
	for dr := -2; dr <= 2; dr++ {
		for dc := -2; dc <= 2; dc++ {
			dist := absInt(dr)
			if d := absInt(dc); d > dist {
				dist = d
			}
			q.setFunc(cr+dr, cc+dc, dist == 0 || dist == 2)
		}
	}
}

func (q *qrMatrix) drawFunctionPatterns(spec qrVersionSpec) {
	q.drawFinder(0, 0)
	q.drawFinder(0, q.size-7)
	q.drawFinder(q.size-7, 0)

	// Timing patterns.
	for i := 8; i < q.size-8; i++ {
		dark := i%2 == 0
		q.setFunc(6, i, dark)
		q.setFunc(i, 6, dark)
	}

	// Alignment patterns (skipping centers overlapping finder patterns).
	for _, r := range spec.alignment {
		for _, c := range spec.alignment {
			if q.reserved[r][c] {
				continue
			}
			q.drawAlignment(r, c)
		}
	}

	// Reserve format info areas and fixed dark module.
	for i := 0; i < 9; i++ {
		if i != 6 {
			q.setFunc(8, i, false)
			q.setFunc(i, 8, false)
		}
	}
	for i := 0; i < 8; i++ {
		q.setFunc(8, q.size-1-i, false)
	}
	for i := 0; i < 7; i++ {
		q.setFunc(q.size-1-i, 8, false)
	}
	q.setFunc(q.size-8, 8, true)

	// Version information (Golay(18,6)) for Version >= 7.
	if spec.version >= 7 {
		vbits := qrVersionInfoBits(spec.version)
		for i := 0; i < 18; i++ {
			dark := (vbits>>uint(i))&1 == 1
			a := q.size - 11 + i%3
			b := i / 3
			q.setFunc(a, b, dark) // bottom-left 3x6
			q.setFunc(b, a, dark) // top-right 6x3
		}
	}
}

func (q *qrMatrix) placeCodewords(codewords []byte, remainderBits int) {
	totalBits := len(codewords)*8 + remainderBits
	bitIdx := 0
	upward := true
	for col := q.size - 1; col >= 1; col -= 2 {
		if col == 6 {
			col = 5 // skip vertical timing column
		}
		for step := 0; step < q.size; step++ {
			r := q.size - 1 - step
			if !upward {
				r = step
			}
			for dx := 0; dx < 2; dx++ {
				c := col - dx
				if q.reserved[r][c] {
					continue
				}
				dark := false
				if bitIdx < len(codewords)*8 {
					dark = (codewords[bitIdx/8]>>uint(7-(bitIdx%8)))&1 == 1
				}
				if bitIdx < totalBits {
					q.modules[r][c] = dark
					bitIdx++
				}
			}
		}
		upward = !upward
	}
}

func qrMaskPredicate(mask, r, c int) bool {
	switch mask {
	case 0:
		return (r+c)%2 == 0
	case 1:
		return r%2 == 0
	case 2:
		return c%3 == 0
	case 3:
		return (r+c)%3 == 0
	case 4:
		return (r/2+c/3)%2 == 0
	case 5:
		return ((r*c)%2)+((r*c)%3) == 0
	case 6:
		return (((r*c)%2)+((r*c)%3))%2 == 0
	case 7:
		return (((r+c)%2)+((r*c)%3))%2 == 0
	default:
		return false
	}
}

func qrFormatInfoBits(ecLevel, mask int) uint32 {
	data := uint32(((ecLevel & 0x3) << 3) | (mask & 0x7)) //nolint:gosec // G115: 5-bit masked format data (0..31)
	rem := data << 10
	for i := 14; i >= 10; i-- {
		if (rem>>uint(i))&1 == 1 {
			rem ^= uint32(qrFormatGen) << uint(i-10)
		}
	}
	return ((data << 10) | rem) ^ qrFormatMask
}

func qrVersionInfoBits(version int) uint32 {
	data := uint32(version & 0x3F) //nolint:gosec // G115: QR version is bounded to 1..10
	rem := data << 12
	for i := 17; i >= 12; i-- {
		if (rem>>uint(i))&1 == 1 {
			rem ^= uint32(qrVersionGen) << uint(i-12)
		}
	}
	return (data << 12) | rem
}

func (q *qrMatrix) applyFormatInfo(mask int) {
	bits := qrFormatInfoBits(qrFormatECLevelL, mask)
	// Around top-left finder: bit 14 -> (8,0) .. bit 0 -> (0,8).
	tlCoords := [15][2]int{
		{8, 0}, {8, 1}, {8, 2}, {8, 3}, {8, 4}, {8, 5}, {8, 7}, {8, 8},
		{7, 8}, {5, 8}, {4, 8}, {3, 8}, {2, 8}, {1, 8}, {0, 8},
	}
	for i := 0; i < 15; i++ {
		dark := (bits>>uint(14-i))&1 == 1
		q.modules[tlCoords[i][0]][tlCoords[i][1]] = dark
	}
	// Split copy: bits 14..8 down bottom-left column, bits 7..0 across top-right row.
	for i := 0; i < 7; i++ {
		q.modules[q.size-1-i][8] = (bits>>uint(14-i))&1 == 1
	}
	for i := 0; i < 8; i++ {
		q.modules[8][q.size-8+i] = (bits>>uint(7-i))&1 == 1
	}
	q.modules[q.size-8][8] = true
}

func (q *qrMatrix) clone() *qrMatrix {
	cp := newQRMatrix(q.size)
	for r := 0; r < q.size; r++ {
		copy(cp.modules[r], q.modules[r])
		copy(cp.reserved[r], q.reserved[r])
	}
	return cp
}

func (q *qrMatrix) applyMask(mask int) {
	for r := 0; r < q.size; r++ {
		for c := 0; c < q.size; c++ {
			if !q.reserved[r][c] && qrMaskPredicate(mask, r, c) {
				q.modules[r][c] = !q.modules[r][c]
			}
		}
	}
	q.applyFormatInfo(mask)
}

func (q *qrMatrix) penaltyScore() int {
	return q.penaltyRuns() + q.penaltyBoxes() + q.penaltyFinderLike() + q.penaltyBalance()
}

func (q *qrMatrix) penaltyRuns() int {
	score := 0
	for i := 0; i < q.size; i++ {
		rowRun, colRun := 1, 1
		for j := 1; j < q.size; j++ {
			if q.modules[i][j] == q.modules[i][j-1] {
				rowRun++
			} else {
				if rowRun >= 5 {
					score += 3 + (rowRun - 5)
				}
				rowRun = 1
			}
			if q.modules[j][i] == q.modules[j-1][i] {
				colRun++
			} else {
				if colRun >= 5 {
					score += 3 + (colRun - 5)
				}
				colRun = 1
			}
		}
		if rowRun >= 5 {
			score += 3 + (rowRun - 5)
		}
		if colRun >= 5 {
			score += 3 + (colRun - 5)
		}
	}
	return score
}

func (q *qrMatrix) penaltyBoxes() int {
	score := 0
	for r := 0; r < q.size-1; r++ {
		for c := 0; c < q.size-1; c++ {
			v := q.modules[r][c]
			if q.modules[r][c+1] == v && q.modules[r+1][c] == v && q.modules[r+1][c+1] == v {
				score += 3
			}
		}
	}
	return score
}

func matchFinderPattern(line []bool, start int) bool {
	// 1011101 preceded or followed by 0000.
	p1 := [11]bool{true, false, true, true, true, false, true, false, false, false, false}
	p2 := [11]bool{false, false, false, false, true, false, true, true, true, false, true}
	m1, m2 := true, true
	for i := 0; i < 11; i++ {
		if line[start+i] != p1[i] {
			m1 = false
		}
		if line[start+i] != p2[i] {
			m2 = false
		}
		if !m1 && !m2 {
			return false
		}
	}
	return true
}

func (q *qrMatrix) penaltyFinderLike() int {
	score := 0
	colLine := make([]bool, q.size)
	for i := 0; i < q.size; i++ {
		for c := 0; c+11 <= q.size; c++ {
			if matchFinderPattern(q.modules[i], c) {
				score += 40
			}
		}
		for r := 0; r < q.size; r++ {
			colLine[r] = q.modules[r][i]
		}
		for r := 0; r+11 <= q.size; r++ {
			if matchFinderPattern(colLine, r) {
				score += 40
			}
		}
	}
	return score
}

func (q *qrMatrix) penaltyBalance() int {
	dark := 0
	for r := 0; r < q.size; r++ {
		for c := 0; c < q.size; c++ {
			if q.modules[r][c] {
				dark++
			}
		}
	}
	total := q.size * q.size
	pct := (dark * 100) / total
	diff := absInt(pct - 50)
	return (diff / 5) * 10
}

func encodeQRMatrix(payload []byte) (*qrMatrix, qrVersionSpec, int, error) {
	spec, err := selectQRSpec(len(payload))
	if err != nil {
		return nil, qrVersionSpec{}, 0, err
	}
	data := encodeQRDataCodewords(payload, spec)
	codewords := interleaveQRCodewords(data, spec)

	base := newQRMatrix(spec.size)
	base.drawFunctionPatterns(spec)
	base.placeCodewords(codewords, spec.remainderBits)

	bestMask := 0
	bestScore := -1
	var best *qrMatrix
	for mask := 0; mask < 8; mask++ {
		cand := base.clone()
		cand.applyMask(mask)
		score := cand.penaltyScore()
		if bestScore < 0 || score < bestScore {
			bestScore = score
			bestMask = mask
			best = cand
		}
	}
	return best, spec, bestMask, nil
}

// GenerateQRCodeSVG encodes payload as an ISO/IEC 18004 QR Code (Byte mode,
// EC Level L, Versions 1..10) and renders a self-contained SVG with a 4-module quiet zone.
func GenerateQRCodeSVG(payload string) (string, error) {
	mat, _, _, err := encodeQRMatrix([]byte(payload))
	if err != nil {
		return "", err
	}
	return renderQRMatrixSVG(mat), nil
}

func renderQRMatrixSVG(mat *qrMatrix) string {
	dim := mat.size + 2*qrQuietZone
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" role="img" aria-label="TOTP QR Code"><rect width="%d" height="%d" fill="#fff"/><path fill="#000" d="`, dim, dim, dim, dim)
	for r := 0; r < mat.size; r++ {
		c := 0
		for c < mat.size {
			if !mat.modules[r][c] {
				c++
				continue
			}
			start := c
			for c < mat.size && mat.modules[r][c] {
				c++
			}
			w := c - start
			fmt.Fprintf(&b, "M%d %dh%dv1h-%dz", start+qrQuietZone, r+qrQuietZone, w, w)
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String()
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}
