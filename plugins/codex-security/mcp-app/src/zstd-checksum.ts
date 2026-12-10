// RFC 8878 §3.1.1 uses the low 32 bits of XXH64 with seed zero. Keep only
// the four accumulators and the unfinished 32-byte stripe between blocks.
const prime1 = 0x9e3779b185ebca87n;
const prime2 = 0xc2b2ae3d27d4eb4fn;
const prime3 = 0x165667b19e3779f9n;
const prime4 = 0x85ebca77c2b2ae63n;
const prime5 = 0x27d4eb2f165667c5n;

function u64(value: bigint) {
  return BigInt.asUintN(64, value);
}

function rotate(value: bigint, shift: bigint) {
  const word = u64(value);
  return u64(word << shift) | (word >> (64n - shift));
}

function round(accumulator: bigint, word: bigint) {
  return u64(rotate(accumulator + word * prime2, 31n) * prime1);
}

export class ZstdChecksum {
  private length = 0n;
  private tail = Buffer.alloc(0);
  private lanes = [u64(prime1 + prime2), prime2, 0n, u64(-prime1)];

  update(chunk: Uint8Array) {
    this.length += BigInt(chunk.length);
    const bytes = this.tail.length
      ? Buffer.concat([this.tail, chunk])
      : Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);
    let offset = 0;
    while (offset + 32 <= bytes.length) {
      for (let i = 0; i < 4; i++, offset += 8) {
        this.lanes[i] = round(this.lanes[i], bytes.readBigUInt64LE(offset));
      }
    }
    this.tail = Buffer.from(bytes.subarray(offset));
  }

  digest() {
    let hash = prime5;
    if (this.length >= 32n) {
      const [a, b, c, d] = this.lanes;
      hash = rotate(a, 1n) + rotate(b, 7n) + rotate(c, 12n) + rotate(d, 18n);
      for (const lane of this.lanes) {
        hash = u64((hash ^ round(0n, lane)) * prime1 + prime4);
      }
    }
    hash = u64(hash + this.length);
    let offset = 0;
    for (; offset + 8 <= this.tail.length; offset += 8) {
      hash ^= round(0n, this.tail.readBigUInt64LE(offset));
      hash = u64(rotate(hash, 27n) * prime1 + prime4);
    }
    if (offset + 4 <= this.tail.length) {
      hash ^= BigInt(this.tail.readUInt32LE(offset)) * prime1;
      hash = u64(rotate(hash, 23n) * prime2 + prime3);
      offset += 4;
    }
    for (; offset < this.tail.length; offset++) {
      hash ^= BigInt(this.tail[offset]) * prime5;
      hash = u64(rotate(hash, 11n) * prime1);
    }
    hash = u64((hash ^ (hash >> 33n)) * prime2);
    hash = u64((hash ^ (hash >> 29n)) * prime3);
    return Number(BigInt.asUintN(32, hash ^ (hash >> 32n)));
  }
}
