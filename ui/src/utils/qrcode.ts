type Level = "L" | "M" | "Q" | "H";

// ISO/IEC 18004 data capacity, error codewords per block and block count by version.
const TABLE: Record<Level, [number[], number[], number[]]> = {
  L: [
    [19,34,55,80,108,136,156,194,232,274,324,370,428,461,523,589,647,721,795,861,932,1006,1094,1174,1276,1370,1468,1531,1631,1735,1843,1955,2071,2191,2306,2434,2566,2702,2812,2956],
    [7,10,15,20,26,18,20,24,30,18,20,24,26,30,22,24,28,30,28,28,28,28,30,30,26,28,30,30,30,30,30,30,30,30,30,30,30,30,30,30],
    [1,1,1,1,1,2,2,2,2,4,4,4,4,4,6,6,6,6,7,8,8,9,9,10,12,12,12,13,14,15,16,17,18,19,19,20,21,22,24,25],
  ],
  M: [
    [16,28,44,64,86,108,124,154,182,216,254,290,334,365,415,453,507,563,627,669,714,782,860,914,1000,1062,1128,1193,1267,1373,1455,1541,1631,1725,1812,1914,1992,2102,2216,2334],
    [10,16,26,18,24,16,18,22,22,26,30,22,22,24,24,28,28,26,26,26,26,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28],
    [1,1,1,2,2,4,4,4,5,5,5,8,9,9,10,10,11,13,14,16,17,17,18,20,21,23,25,26,28,29,31,33,35,37,38,40,43,45,47,49],
  ],
  Q: [
    [13,22,34,48,62,76,88,110,132,154,180,206,244,261,295,325,367,397,445,485,512,568,614,664,718,754,808,871,911,985,1033,1115,1171,1231,1286,1354,1426,1502,1582,1666],
    [13,22,18,26,18,24,18,22,20,24,28,26,24,20,30,24,28,28,26,30,28,30,30,30,30,28,30,30,30,30,30,30,30,30,30,30,30,30,30,30],
    [1,1,2,2,4,4,6,6,8,8,8,10,12,16,12,17,16,18,21,20,23,23,25,27,29,34,34,35,38,40,43,45,48,51,53,56,59,62,65,68],
  ],
  H: [
    [9,16,26,36,46,60,66,86,100,122,140,158,180,197,223,253,283,313,341,385,406,442,464,514,538,596,628,661,701,745,793,845,901,961,986,1054,1096,1142,1222,1276],
    [17,28,22,16,22,28,26,26,24,28,24,28,22,24,24,30,28,28,26,28,30,24,30,30,30,30,30,30,30,30,30,30,30,30,30,30,30,30,30,30],
    [1,1,2,4,4,4,5,6,8,8,11,11,16,16,18,16,19,21,25,25,25,34,30,32,35,37,40,42,45,48,51,54,57,60,63,66,70,74,77,81],
  ],
};

function multiply(a: number, b: number): number {
  let result = 0;
  for (let i = 0; i < 8; i++) {
    if (b & 1) result ^= a;
    b >>>= 1;
    a = (a << 1) ^ ((a & 0x80) ? 0x11d : 0);
  }
  return result;
}

function parity(data: number[], count: number): number[] {
  let generator = [1];
  let root = 1;
  for (let i = 0; i < count; i++) {
    const next = new Array<number>(generator.length + 1).fill(0);
    for (let j = 0; j < generator.length; j++) {
      next[j] ^= generator[j];
      next[j + 1] ^= multiply(generator[j], root);
    }
    generator = next;
    root = multiply(root, 2);
  }
  const remainder = new Array<number>(count).fill(0);
  for (const byte of data) {
    const factor = byte ^ remainder.shift()!;
    remainder.push(0);
    for (let i = 0; i < count; i++) remainder[i] ^= multiply(generator[i + 1], factor);
  }
  return remainder;
}

function maskBit(mask: number, x: number, y: number): boolean {
  switch (mask) {
    case 0: return (x + y) % 2 === 0;
    case 1: return y % 2 === 0;
    case 2: return x % 3 === 0;
    case 3: return (x + y) % 3 === 0;
    case 4: return (Math.floor(y / 2) + Math.floor(x / 3)) % 2 === 0;
    case 5: return (x * y) % 2 + (x * y) % 3 === 0;
    case 6: return ((x * y) % 2 + (x * y) % 3) % 2 === 0;
    default: return ((x + y) % 2 + (x * y) % 3) % 2 === 0;
  }
}

function score(grid: boolean[][]): number {
  const size = grid.length;
  let penalty = 0, dark = 0;
  for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) {
    if (grid[y][x]) dark++;
    if (x + 1 < size && y + 1 < size && grid[y][x] === grid[y][x + 1] &&
        grid[y][x] === grid[y + 1][x] && grid[y][x] === grid[y + 1][x + 1]) penalty += 3;
  }
  for (let axis = 0; axis < 2; axis++) for (let a = 0; a < size; a++) {
    let run = 1;
    const cells = Array.from({ length: size }, (_, b) => axis ? grid[b][a] : grid[a][b]);
    for (let b = 1; b < size; b++) {
      if (cells[b] === cells[b - 1]) run++;
      else { if (run >= 5) penalty += run - 2; run = 1; }
    }
    if (run >= 5) penalty += run - 2;
    const line = cells.map((v) => v ? "1" : "0").join("");
    for (let b = 0; b + 11 <= size; b++) {
      const slice = line.slice(b, b + 11);
      if (slice === "00001011101" || slice === "10111010000") penalty += 40;
    }
  }
  return penalty + Math.floor(Math.abs(dark * 20 - size * size * 10) / (size * size)) * 10;
}

export function qrMatrix(text: string): boolean[][] {
  const bytes = new TextEncoder().encode(text);
  try {
    const fits = (version: number, level: Level) =>
      12 + 4 + (version < 10 ? 8 : 16) + bytes.length * 8 <= TABLE[level][0][version - 1] * 8;
    let version = 1;
    while (version <= 40 && !fits(version, "L")) version++;
    if (version > 40) throw new RangeError("链接过长，无法生成二维码。");
    const level = (["H", "Q", "M", "L"] as const).find((candidate) => fits(version, candidate))!;
    const [capacities, ecc, blockCounts] = TABLE[level];
    const capacity = capacities[version - 1], blocks = blockCounts[version - 1], eccCount = ecc[version - 1];
    const bits: number[] = [];
    const append = (value: number, count: number) => {
      for (let i = count - 1; i >= 0; i--) bits.push((value >>> i) & 1);
    };
    append(7, 4); append(26, 8); // ECI: UTF-8
    append(4, 4); append(bytes.length, version < 10 ? 8 : 16);
    for (const byte of bytes) append(byte, 8);
    const terminator = Math.min(4, capacity * 8 - bits.length);
    for (let i = 0; i < terminator; i++) bits.push(0);
    while (bits.length % 8) bits.push(0);
    const data: number[] = [];
    for (let i = 0; i < bits.length; i += 8) data.push(bits.slice(i, i + 8).reduce((a, b) => a * 2 + b, 0));
    while (data.length < capacity) data.push((data.length - Math.ceil(bits.length / 8)) % 2 ? 0x11 : 0xec);
    const shortLength = Math.floor(capacity / blocks), shortCount = blocks - capacity % blocks;
    const chunks: number[][] = [], errors: number[][] = [];
    let offset = 0;
    for (let i = 0; i < blocks; i++) {
      const length = shortLength + Number(i >= shortCount);
      const chunk = data.slice(offset, offset + length);
      chunks.push(chunk); errors.push(parity(chunk, eccCount)); offset += length;
    }
    const codewords: number[] = [];
    for (let i = 0; i <= shortLength; i++) for (const chunk of chunks) if (i < chunk.length) codewords.push(chunk[i]);
    for (let i = 0; i < eccCount; i++) for (const error of errors) codewords.push(error[i]);

    const size = version * 4 + 17;
    const grid = Array.from({ length: size }, () => new Array<boolean>(size).fill(false));
    const reserved = Array.from({ length: size }, () => new Array<boolean>(size).fill(false));
    const put = (x: number, y: number, dark: boolean) => {
      if (x >= 0 && y >= 0 && x < size && y < size) { grid[y][x] = dark; reserved[y][x] = true; }
    };
    for (let i = 0; i < size; i++) { put(6, i, i % 2 === 0); put(i, 6, i % 2 === 0); }
    for (const [cx, cy] of [[3,3], [size - 4,3], [3,size - 4]]) {
      for (let dy = -4; dy <= 4; dy++) for (let dx = -4; dx <= 4; dx++) {
        const distance = Math.max(Math.abs(dx), Math.abs(dy));
        put(cx + dx, cy + dy, distance !== 2 && distance !== 4);
      }
    }
    if (version >= 2) {
      const count = Math.floor(version / 7) + 2;
      const step = version === 32 ? 26 : Math.floor((version * 4 + count * 2 + 1) / (count * 2 - 2)) * 2;
      const positions = [6];
      for (let i = count - 2; i >= 0; i--) positions.push(size - 7 - i * step);
      for (const y of positions) for (const x of positions) {
        if ((x === 6 && y === 6) || (x === 6 && y === size - 7) || (x === size - 7 && y === 6)) continue;
        for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++)
          put(x + dx, y + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
      }
    }
    const format = (mask: number) => {
      const value = ({ L: 1, M: 0, Q: 3, H: 2 }[level] << 3) | mask;
      let rem = value;
      for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
      const word = ((value << 10) | rem) ^ 0x5412;
      const bit = (i: number) => ((word >>> i) & 1) !== 0;
      for (let i = 0; i <= 5; i++) put(8, i, bit(i));
      put(8, 7, bit(6)); put(8, 8, bit(7)); put(7, 8, bit(8));
      for (let i = 9; i < 15; i++) put(14 - i, 8, bit(i));
      for (let i = 0; i < 8; i++) put(size - 1 - i, 8, bit(i));
      for (let i = 8; i < 15; i++) put(8, size - 15 + i, bit(i));
      put(8, size - 8, true);
    };
    format(0);
    if (version >= 7) {
      let rem = version;
      for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
      const word = (version << 12) | rem;
      for (let i = 0; i < 18; i++) {
        const x = size - 11 + i % 3, y = Math.floor(i / 3), bit = ((word >>> i) & 1) !== 0;
        put(x, y, bit); put(y, x, bit);
      }
    }
    let index = 0;
    for (let right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right--;
      for (let row = 0; row < size; row++) {
        const y = ((right + 1) & 2) === 0 ? size - 1 - row : row;
        for (let dx = 0; dx < 2; dx++) {
          const x = right - dx;
          if (!reserved[y][x]) {
            grid[y][x] = index < codewords.length * 8 && ((codewords[index >>> 3] >>> (7 - index % 8)) & 1) !== 0;
            index++;
          }
        }
      }
    }
    let best: boolean[][] = [], bestScore = Infinity;
    for (let mask = 0; mask < 8; mask++) {
      for (let y = 0; y < size; y++) for (let x = 0; x < size; x++)
        if (!reserved[y][x] && maskBit(mask, x, y)) grid[y][x] = !grid[y][x];
      format(mask);
      const current = score(grid);
      if (current < bestScore) { bestScore = current; best = grid.map((row) => [...row]); }
      for (let y = 0; y < size; y++) for (let x = 0; x < size; x++)
        if (!reserved[y][x] && maskBit(mask, x, y)) grid[y][x] = !grid[y][x];
    }
    return best;
  } finally {
    bytes.fill(0);
  }
}
