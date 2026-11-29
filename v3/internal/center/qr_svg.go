package center

import (
	"fmt"
	"html/template"
	"strings"
)

type qrVersionSpec struct {
	version    int
	dataCap    int
	totalData  int
	ecPerBlock int
	g1Blocks   int
	g1Data     int
	g2Blocks   int
	g2Data     int
	align      []int
}

// ISO/IEC 18004 Error Correction Level M parameters for Byte mode (V1..V10).
var qrSpecsM = []qrVersionSpec{
	{1, 14, 16, 10, 1, 16, 0, 0, nil},
	{2, 26, 28, 16, 1, 28, 0, 0, []int{6, 18}},
	{3, 42, 44, 26, 1, 44, 0, 0, []int{6, 22}},
	{4, 62, 64, 18, 2, 32, 0, 0, []int{6, 26}},
	{5, 84, 86, 24, 2, 43, 0, 0, []int{6, 30}},
	{6, 106, 108, 16, 4, 27, 0, 0, []int{6, 34}},
	{7, 122, 124, 18, 4, 31, 0, 0, []int{6, 22, 38}},
	{8, 152, 154, 22, 2, 38, 2, 39, []int{6, 24, 42}},
	{9, 180, 182, 22, 3, 36, 2, 37, []int{6, 26, 46}},
	{10, 213, 216, 26, 4, 43, 1, 44, []int{6, 28, 50}},
}

var (
	qrGFExp [512]byte
	qrGFLog [256]byte
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		qrGFExp[i] = byte(x)
		qrGFExp[i+255] = byte(x)
		qrGFLog[x] = byte(i)
		x <<= 1
		if x >= 256 {
			x ^= 0x11d
		}
	}
	qrGFExp[510] = 1
}

func qrGFMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return qrGFExp[int(qrGFLog[a])+int(qrGFLog[b])]
}

func qrRSRemainder(data []byte, ecLen int) []byte {
	gen := []byte{1}
	for i := 0; i < ecLen; i++ {
		next := make([]byte, len(gen)+1)
		factor := qrGFExp[i]
		for j, coef := range gen {
			next[j] ^= coef
			next[j+1] ^= qrGFMul(coef, factor)
		}
		gen = next
	}
	rem := make([]byte, ecLen)
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[ecLen-1] = 0
		for j := 0; j < ecLen; j++ {
			rem[j] ^= qrGFMul(gen[j+1], factor)
		}
	}
	return rem
}

type qrBitBuf struct {
	bits []bool
}

func (b *qrBitBuf) appendBits(val uint32, count int) {
	for i := count - 1; i >= 0; i-- {
		b.bits = append(b.bits, ((val>>i)&1) != 0)
	}
}

func qrEncodeMatrix(payload []byte) ([][]bool, error) {
	var spec *qrVersionSpec
	for i := range qrSpecsM {
		if len(payload) <= qrSpecsM[i].dataCap {
			spec = &qrSpecsM[i]
			break
		}
	}
	if spec == nil {
		return nil, fmt.Errorf("qr payload too large: %d", len(payload))
	}
	buf := qrBitBuf{}
	buf.appendBits(0b0100, 4) // Byte mode
	countBits := 8
	if spec.version >= 10 {
		countBits = 16
	}
	buf.appendBits(uint32(len(payload)), countBits)
	for _, b := range payload {
		buf.appendBits(uint32(b), 8)
	}
	capBits := spec.totalData * 8
	term := min(4, capBits-len(buf.bits))
	buf.appendBits(0, term)
	if rem := len(buf.bits) % 8; rem != 0 {
		buf.appendBits(0, 8-rem)
	}
	data := make([]byte, len(buf.bits)/8, spec.totalData)
	for i, bit := range buf.bits {
		if bit {
			data[i/8] |= 1 << (7 - (i % 8))
		}
	}
	padBytes := [2]byte{0xec, 0x11}
	for idx := 0; len(data) < spec.totalData; idx++ {
		data = append(data, padBytes[idx&1])
	}
	totalBlocks := spec.g1Blocks + spec.g2Blocks
	dataBlocks := make([][]byte, 0, totalBlocks)
	ecBlocks := make([][]byte, 0, totalBlocks)
	pos := 0
	for i := 0; i < spec.g1Blocks; i++ {
		block := data[pos : pos+spec.g1Data]
		pos += spec.g1Data
		dataBlocks = append(dataBlocks, block)
		ecBlocks = append(ecBlocks, qrRSRemainder(block, spec.ecPerBlock))
	}
	for i := 0; i < spec.g2Blocks; i++ {
		block := data[pos : pos+spec.g2Data]
		pos += spec.g2Data
		dataBlocks = append(dataBlocks, block)
		ecBlocks = append(ecBlocks, qrRSRemainder(block, spec.ecPerBlock))
	}
	codewords := make([]byte, 0, spec.totalData+totalBlocks*spec.ecPerBlock)
	maxDataLen := max(spec.g1Data, spec.g2Data)
	for col := 0; col < maxDataLen; col++ {
		for _, blk := range dataBlocks {
			if col < len(blk) {
				codewords = append(codewords, blk[col])
			}
		}
	}
	for col := 0; col < spec.ecPerBlock; col++ {
		for _, blk := range ecBlocks {
			codewords = append(codewords, blk[col])
		}
	}
	size := 17 + 4*spec.version
	grid := make([][]bool, size)
	isFunc := make([][]bool, size)
	for y := 0; y < size; y++ {
		grid[y] = make([]bool, size)
		isFunc[y] = make([]bool, size)
	}
	setFunc := func(x, y int, dark bool) {
		grid[y][x] = dark
		isFunc[y][x] = true
	}
	drawFinder := func(ox, oy int) {
		for dy := -1; dy <= 7; dy++ {
			for dx := -1; dx <= 7; dx++ {
				x, y := ox+dx, oy+dy
				if x < 0 || y < 0 || x >= size || y >= size {
					continue
				}
				dist := max(qrAbs(dx-3), qrAbs(dy-3))
				dark := dx >= 0 && dx <= 6 && dy >= 0 && dy <= 6 && dist != 2
				setFunc(x, y, dark)
			}
		}
	}
	drawFinder(0, 0)
	drawFinder(size-7, 0)
	drawFinder(0, size-7)
	for _, cy := range spec.align {
		for _, cx := range spec.align {
			if isFunc[cy][cx] {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					setFunc(cx+dx, cy+dy, max(qrAbs(dx), qrAbs(dy)) != 1)
				}
			}
		}
	}
	for i := 8; i < size-8; i++ {
		if !isFunc[6][i] {
			setFunc(i, 6, i%2 == 0)
		}
		if !isFunc[i][6] {
			setFunc(6, i, i%2 == 0)
		}
	}
	// Reserve format info cells and fixed dark module.
	for i := 0; i <= 8; i++ {
		if !isFunc[8][i] {
			isFunc[8][i] = true
		}
		if !isFunc[i][8] {
			isFunc[i][8] = true
		}
	}
	for i := size - 8; i < size; i++ {
		isFunc[8][i] = true
	}
	for i := size - 7; i < size; i++ {
		isFunc[i][8] = true
	}
	setFunc(8, 4*spec.version+9, true)
	if spec.version >= 7 {
		vBits := qrVersionInfoBits(spec.version)
		for i := 0; i < 18; i++ {
			dark := ((vBits >> i) & 1) != 0
			a, b := size-11+i%3, i/3
			setFunc(a, b, dark)
			setFunc(b, a, dark)
		}
	}
	// Place data codewords in 2-column zig-zag.
	bitIdx := 0
	totalBits := len(codewords) * 8
	upward := true
	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for step := 0; step < size; step++ {
			y := step
			if upward {
				y = size - 1 - step
			}
			for colOff := 0; colOff < 2; colOff++ {
				x := right - colOff
				if isFunc[y][x] {
					continue
				}
				if bitIdx < totalBits {
					grid[y][x] = ((codewords[bitIdx/8] >> (7 - (bitIdx % 8))) & 1) != 0
				}
				bitIdx++
			}
		}
		upward = !upward
	}
	// Evaluate all 8 standard masks and pick the lowest penalty score.
	bestMask := 0
	bestScore := 1<<30 - 1
	var bestGrid [][]bool
	for mask := 0; mask < 8; mask++ {
		candidate := qrApplyMask(grid, isFunc, mask)
		qrWriteFormatBits(candidate, mask)
		score := qrPenaltyScore(candidate)
		if score < bestScore {
			bestScore, bestMask, bestGrid = score, mask, candidate
		}
	}
	_ = bestMask
	return bestGrid, nil
}

func qrAbs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func qrVersionInfoBits(ver int) int {
	rem := ver << 12
	for i := 17; i >= 12; i-- {
		if (rem>>i)&1 != 0 {
			rem ^= 0x1f25 << (i - 12)
		}
	}
	return (ver << 12) | rem
}

func qrFormatInfoBits(mask int) int {
	// Error correction level M = 0b00.
	data := mask & 7
	rem := data << 10
	for i := 14; i >= 10; i-- {
		if (rem>>i)&1 != 0 {
			rem ^= 0x537 << (i - 10)
		}
	}
	return ((data << 10) | rem) ^ 0x5412
}

func qrWriteFormatBits(grid [][]bool, mask int) {
	size := len(grid)
	bits := qrFormatInfoBits(mask)
	for i := 0; i <= 5; i++ {
		grid[i][8] = ((bits >> i) & 1) != 0
	}
	grid[7][8] = ((bits >> 6) & 1) != 0
	grid[8][8] = ((bits >> 7) & 1) != 0
	grid[8][7] = ((bits >> 8) & 1) != 0
	for i := 9; i < 15; i++ {
		grid[8][14-i] = ((bits >> i) & 1) != 0
	}
	for i := 0; i < 8; i++ {
		grid[8][size-1-i] = ((bits >> i) & 1) != 0
	}
	for i := 8; i < 15; i++ {
		grid[size-15+i][8] = ((bits >> i) & 1) != 0
	}
}

func qrMaskBit(mask, x, y int) bool {
	switch mask {
	case 0:
		return (x+y)%2 == 0
	case 1:
		return y%2 == 0
	case 2:
		return x%3 == 0
	case 3:
		return (x+y)%3 == 0
	case 4:
		return (y/2+x/3)%2 == 0
	case 5:
		return (x*y)%2+(x*y)%3 == 0
	case 6:
		return ((x*y)%2+(x*y)%3)%2 == 0
	default:
		return ((x+y)%2+(x*y)%3)%2 == 0
	}
}

func qrApplyMask(base, isFunc [][]bool, mask int) [][]bool {
	size := len(base)
	out := make([][]bool, size)
	for y := 0; y < size; y++ {
		row := make([]bool, size)
		for x := 0; x < size; x++ {
			v := base[y][x]
			if !isFunc[y][x] && qrMaskBit(mask, x, y) {
				v = !v
			}
			row[x] = v
		}
		out[y] = row
	}
	return out
}

func qrPenaltyScore(grid [][]bool) int {
	size := len(grid)
	score := 0
	// Rule 1: adjacent modules in row/col of same color.
	for y := 0; y < size; y++ {
		runColor, runLen := grid[y][0], 1
		for x := 1; x < size; x++ {
			if grid[y][x] == runColor {
				runLen++
				if runLen == 5 {
					score += 3
				}
				if runLen > 5 {
					score++
				}
				continue
			}
			runColor, runLen = grid[y][x], 1
		}
	}
	for x := 0; x < size; x++ {
		runColor, runLen := grid[0][x], 1
		for y := 1; y < size; y++ {
			if grid[y][x] == runColor {
				runLen++
				if runLen == 5 {
					score += 3
				}
				if runLen > 5 {
					score++
				}
				continue
			}
			runColor, runLen = grid[y][x], 1
		}
	}
	// Rule 2: 2x2 blocks of same color.
	for y := 0; y < size-1; y++ {
		for x := 0; x < size-1; x++ {
			c := grid[y][x]
			if grid[y][x+1] == c && grid[y+1][x] == c && grid[y+1][x+1] == c {
				score += 3
			}
		}
	}
	// Rule 3: finder-like patterns in rows/cols.
	patA := [11]bool{true, false, true, true, true, false, true, false, false, false, false}
	patB := [11]bool{false, false, false, false, true, false, true, true, true, false, true}
	for y := 0; y < size; y++ {
		for x := 0; x <= size-11; x++ {
			matchA, matchB := true, true
			for k := 0; k < 11; k++ {
				if grid[y][x+k] != patA[k] {
					matchA = false
				}
				if grid[y][x+k] != patB[k] {
					matchB = false
				}
			}
			if matchA || matchB {
				score += 40
			}
		}
	}
	for x := 0; x < size; x++ {
		for y := 0; y <= size-11; y++ {
			matchA, matchB := true, true
			for k := 0; k < 11; k++ {
				if grid[y+k][x] != patA[k] {
					matchA = false
				}
				if grid[y+k][x] != patB[k] {
					matchB = false
				}
			}
			if matchA || matchB {
				score += 40
			}
		}
	}
	// Rule 4: dark module balance.
	dark := 0
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			if grid[y][x] {
				dark++
			}
		}
	}
	total := size * size
	k := qrAbs(dark*20-total*10) / total
	return score + k*10
}

// RenderQRSVG renders payload into a self-contained inline SVG QR code with a
// 4-module quiet zone so it satisfies strict CSP without external requests.
func RenderQRSVG(payload string) (template.HTML, error) {
	matrix, err := qrEncodeMatrix([]byte(payload))
	if err != nil {
		return "", err
	}
	size := len(matrix)
	quiet := 4
	dim := size + quiet*2
	var path strings.Builder
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			if !matrix[y][x] {
				continue
			}
			fmt.Fprintf(&path, "M%d %dh1v1h-1z", x+quiet, y+quiet)
		}
	}
	svg := fmt.Sprintf(`<svg class="totp-qr-svg" viewBox="0 0 %d %d" width="196" height="196" role="img" aria-label="TOTP 二维码" shape-rendering="crispEdges"><rect width="%d" height="%d" fill="#ffffff"/><path fill="#0f172a" d="%s"/></svg>`, dim, dim, dim, dim, path.String())
	return template.HTML(svg), nil
}
