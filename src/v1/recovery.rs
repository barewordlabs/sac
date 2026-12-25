//! Optional byte-exact recovery records. Ordinary SAC readers never consult them.
//!
//! Records can be a portable sidecar or an optional embedded recovery profile.
//! Checksums turn damaged blocks into erasures; a systematic Cauchy Reed-Solomon
//! code repairs them. Neither hashes nor parity establish publisher authority.
use super::{Error, Result, corrupt, domain_hash};
use std::io::{Read, Seek, SeekFrom, Write};
use std::time::{Duration, Instant};

pub mod embedded;

const HEADER: usize = 128;
const MAGIC: &[u8; 8] = b"SAC1REC\0";

/// How data is divided and how much parity protects it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryOptions {
    /// Power of two, 1 KiB through 1 MiB. Smaller blocks localize damage.
    pub block_size: u32,
    /// Data blocks in one stripe.
    pub data_shards: u16,
    /// Parity blocks in one stripe: this many lost blocks can be restored.
    pub parity_shards: u16,
}
impl Default for RecoveryOptions {
    fn default() -> Self {
        Self {
            block_size: 16 * 1024,
            data_shards: 100,
            parity_shards: 10,
        }
    }
}
impl RecoveryOptions {
    /// Percentage of data blocks, rounded up; checksums/framing are additional.
    pub fn with_percent(percent: u16) -> Result<Self> {
        if !(1..=100).contains(&percent) {
            return Err(corrupt("recovery percentage must be 1 through 100"));
        }
        Ok(Self {
            parity_shards: percent,
            ..Self::default()
        })
    }
    fn validate(self) -> Result<()> {
        if !(1024..=1024 * 1024).contains(&self.block_size)
            || !self.block_size.is_power_of_two()
            || !(1..=128).contains(&self.data_shards)
            || !(1..=128).contains(&self.parity_shards)
            || self.data_shards + self.parity_shards > 256
        {
            return Err(corrupt("recovery block/code geometry"));
        }
        Ok(())
    }
}

/// Bounds on creating or using parity records.
#[derive(Clone, Debug)]
pub struct RecoveryLimits {
    /// Largest protected file.
    pub max_source_bytes: u64,
    /// Largest record file.
    pub max_record_bytes: u64,
    /// Largest repaired file.
    pub max_output_bytes: u64,
    /// Memory for blocks and tables.
    pub max_memory_bytes: u64,
    /// Number of stripes.
    pub max_stripes: u64,
    /// Time from the start of the operation.
    pub max_duration: Duration,
}
impl Default for RecoveryLimits {
    fn default() -> Self {
        Self {
            max_source_bytes: 64 << 30,
            max_record_bytes: 128 << 30,
            max_output_bytes: 128 << 30,
            max_memory_bytes: 64 << 20,
            max_stripes: 1_000_000,
            max_duration: Duration::from_secs(3600),
        }
    }
}

/// What a record file protects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryInfo {
    /// Block size and parity.
    pub options: RecoveryOptions,
    /// Length of the protected file.
    pub source_bytes: u64,
    /// BLAKE3 digest of the protected file.
    pub source_digest: [u8; 32],
    /// Number of stripes.
    pub stripes: u64,
    /// Length of the record file.
    pub record_bytes: u64,
}
impl RecoveryInfo {
    fn new(options: RecoveryOptions, source_bytes: u64, source_digest: [u8; 32]) -> Result<Self> {
        options.validate()?;
        if source_bytes == 0 {
            return Err(corrupt("empty recovery source"));
        }
        let stripes =
            source_bytes.div_ceil(u64::from(options.block_size) * u64::from(options.data_shards));
        let mut info = Self {
            options,
            source_bytes,
            source_digest,
            stripes,
            record_bytes: 0,
        };
        let (k, m) = info.geometry(stripes - 1);
        info.record_bytes = (HEADER as u64 * 2)
            .checked_add(
                (stripes - 1)
                    .checked_mul(info.stripe_span(
                        usize::from(options.data_shards),
                        usize::from(options.parity_shards),
                    ))
                    .ok_or(Error::Limit("recovery record size"))?,
            )
            .and_then(|n| n.checked_add(info.stripe_span(k, m)))
            .ok_or(Error::Limit("recovery record size"))?;
        Ok(info)
    }
    fn geometry(self, stripe: u64) -> (usize, usize) {
        let o = self.options;
        let remaining =
            self.source_bytes - stripe * u64::from(o.block_size) * u64::from(o.data_shards);
        let k = remaining
            .div_ceil(u64::from(o.block_size))
            .min(u64::from(o.data_shards)) as usize;
        let m = (k * usize::from(o.parity_shards)).div_ceil(usize::from(o.data_shards));
        (k, m)
    }
    fn stripe_span(self, k: usize, m: usize) -> u64 {
        (2 * ((k + m) * 32 + 32) + m * self.options.block_size as usize) as u64
    }
    fn encode(self) -> [u8; HEADER] {
        let mut b = [0; HEADER];
        b[..8].copy_from_slice(MAGIC);
        b[8..12].copy_from_slice(&1u32.to_le_bytes());
        b[12..16].copy_from_slice(&(HEADER as u32).to_le_bytes());
        b[16..24].copy_from_slice(&self.source_bytes.to_le_bytes());
        b[24..28].copy_from_slice(&self.options.block_size.to_le_bytes());
        b[28..30].copy_from_slice(&self.options.data_shards.to_le_bytes());
        b[30..32].copy_from_slice(&self.options.parity_shards.to_le_bytes());
        b[32..40].copy_from_slice(&self.stripes.to_le_bytes());
        b[40..48].copy_from_slice(&self.record_bytes.to_le_bytes());
        b[48..80].copy_from_slice(&self.source_digest);
        let hash = domain_hash(b"SAC1/recovery-header\0", &b[..96]);
        b[96..].copy_from_slice(&hash.0);
        b
    }
    fn decode(b: &[u8; HEADER]) -> Result<Self> {
        if &b[..8] != MAGIC
            || b[8..12] != 1u32.to_le_bytes()
            || b[12..16] != (HEADER as u32).to_le_bytes()
            || b[80..96] != [0; 16]
            || domain_hash(b"SAC1/recovery-header\0", &b[..96]).0 != b[96..]
        {
            return Err(corrupt("recovery header"));
        }
        let info = Self::new(
            RecoveryOptions {
                block_size: u32::from_le_bytes(b[24..28].try_into().unwrap()),
                data_shards: u16::from_le_bytes(b[28..30].try_into().unwrap()),
                parity_shards: u16::from_le_bytes(b[30..32].try_into().unwrap()),
            },
            u64::from_le_bytes(b[16..24].try_into().unwrap()),
            b[48..80].try_into().unwrap(),
        )?;
        if info.stripes != u64::from_le_bytes(b[32..40].try_into().unwrap())
            || info.record_bytes != u64::from_le_bytes(b[40..48].try_into().unwrap())
        {
            return Err(corrupt("recovery length/stripe count"));
        }
        Ok(info)
    }
    fn check(self, limits: &RecoveryLimits) -> Result<()> {
        // Account blocks, equations, reconstructed output and bounded metadata.
        let o = self.options;
        let memory = (u64::from(o.data_shards) + 2 * u64::from(o.parity_shards) + 2)
            * u64::from(o.block_size)
            + 256 * 1024;
        if self.source_bytes > limits.max_source_bytes
            || self.record_bytes > limits.max_record_bytes
            || self.stripes > limits.max_stripes
            || memory > limits.max_memory_bytes
        {
            return Err(Error::Limit("recovery input, stripes or memory"));
        }
        Ok(())
    }
}

/// What a repair did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryReport {
    /// The records that it used.
    pub info: RecoveryInfo,
    /// Damaged data blocks that were restored.
    pub repaired_data_shards: u64,
    /// Damaged parity blocks. They reduce what can still be repaired.
    pub damaged_parity_shards: u64,
    /// Damaged copies of the record file's own description.
    pub degraded_metadata_copies: u64,
}

fn time_check(start: Instant, limits: &RecoveryLimits) -> Result<()> {
    if start.elapsed() > limits.max_duration {
        return Err(Error::Limit("recovery duration"));
    }
    Ok(())
}
fn read_at<R: Read + Seek>(input: &mut R, offset: u64, bytes: &mut [u8]) -> Result<usize> {
    input.seek(SeekFrom::Start(offset))?;
    let mut n = 0;
    while n < bytes.len() {
        match input.read(&mut bytes[n..]) {
            Ok(0) => break,
            Ok(count) => n += count,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(n)
}
fn read_header<R: Read + Seek>(input: &mut R, at: u64) -> Result<Option<RecoveryInfo>> {
    let mut b = [0; HEADER];
    if read_at(input, at, &mut b)? != HEADER {
        return Ok(None);
    }
    Ok(RecoveryInfo::decode(&b).ok())
}
/// Admit either intact header copy, rejecting conflicting valid copies.
pub fn inspect<R: Read + Seek>(records: &mut R, limits: &RecoveryLimits) -> Result<RecoveryInfo> {
    let len = records.seek(SeekFrom::End(0))?;
    if len > limits.max_record_bytes {
        return Err(Error::Limit("recovery record input"));
    }
    let first = read_header(records, 0)?;
    let last = if len >= HEADER as u64 * 2 {
        read_header(records, len - HEADER as u64)?
    } else {
        None
    };
    if first.zip(last).is_some_and(|(a, b)| a != b) {
        return Err(corrupt("conflicting recovery headers"));
    }
    let info = first
        .or(last)
        .ok_or_else(|| corrupt("no intact recovery header"))?;
    info.check(limits)?;
    if len > info.record_bytes {
        return Err(corrupt("recovery record trailing bytes"));
    }
    Ok(info)
}
fn source_hasher() -> blake3::Hasher {
    let mut h = blake3::Hasher::new();
    h.update(b"SAC1/recovery-source\0");
    h
}
fn source_hash<R: Read + Seek>(
    source: &mut R,
    len: u64,
    start: Instant,
    limits: &RecoveryLimits,
) -> Result<[u8; 32]> {
    source.seek(SeekFrom::Start(0))?;
    let mut left = len;
    let mut buffer = vec![0; 64 * 1024];
    let mut hash = source_hasher();
    while left > 0 {
        time_check(start, limits)?;
        let n = left.min(buffer.len() as u64) as usize;
        source.read_exact(&mut buffer[..n])?;
        hash.update(&buffer[..n]);
        left -= n as u64;
    }
    Ok(*hash.finalize().as_bytes())
}
fn block_hash(stripe: u64, index: usize, block: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"SAC1/recovery-block\0");
    h.update(&stripe.to_le_bytes());
    h.update(&(index as u16).to_le_bytes());
    h.update(block);
    *h.finalize().as_bytes()
}
fn metadata_hash(stripe: u64, bytes: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"SAC1/recovery-metadata\0");
    h.update(&stripe.to_le_bytes());
    h.update(bytes);
    *h.finalize().as_bytes()
}

/// Generate records for exact source bytes. The caller must exclude writers.
/// Output is provisional until success; the source is checked across both passes.
pub fn create<R: Read + Seek, W: Write>(
    source: &mut R,
    output: &mut W,
    options: RecoveryOptions,
    limits: &RecoveryLimits,
) -> Result<RecoveryInfo> {
    let start = Instant::now();
    let len = source.seek(SeekFrom::End(0))?;
    let mut info = RecoveryInfo::new(options, len, [0; 32])?;
    info.check(limits)?;
    if info.record_bytes > limits.max_output_bytes {
        return Err(Error::Limit("recovery output"));
    }
    info.source_digest = source_hash(source, len, start, limits)?;
    output.write_all(&info.encode())?;
    source.seek(SeekFrom::Start(0))?;
    let gf = Galois::shared();
    let mut second = source_hasher();
    let mut left = len;
    let b = options.block_size as usize;
    let (max_k, max_m) = info.geometry(0);
    // Stream one active data block at a time (staying L1-resident) instead of
    // retaining all `k` data blocks simultaneously.
    let mut block_buf = vec![0u8; b];
    let mut parity_buf = vec![0u8; max_m * b];
    let mut metadata = Vec::with_capacity((max_k + max_m) * 32 + 32);
    let mut factors = [0u8; 128];
    for stripe in 0..info.stripes {
        time_check(start, limits)?;
        let (k, m) = info.geometry(stripe);
        let active_parity = &mut parity_buf[..m * b];
        active_parity.fill(0);
        metadata.clear();
        for col in 0..k {
            time_check(start, limits)?;
            let n = left.min(b as u64) as usize;
            source.read_exact(&mut block_buf[..n])?;
            if n < b {
                block_buf[n..].fill(0);
            }
            second.update(&block_buf[..n]);
            left -= n as u64;
            metadata.extend_from_slice(&block_hash(stripe, col, &block_buf));
            for (row, factor) in factors[..m].iter_mut().enumerate() {
                *factor = gf.inv((col ^ (k + row)) as u8);
            }
            gf.add_scaled_multi(active_parity, m, b, &block_buf, &factors[..m]);
        }
        for row in 0..m {
            metadata.extend_from_slice(&block_hash(
                stripe,
                k + row,
                &active_parity[row * b..(row + 1) * b],
            ));
        }
        let meta_digest = metadata_hash(stripe, &metadata);
        metadata.extend_from_slice(&meta_digest);
        output.write_all(&metadata)?;
        output.write_all(active_parity)?;
        output.write_all(&metadata)?;
    }
    if *second.finalize().as_bytes() != info.source_digest || source.seek(SeekFrom::End(0))? != len
    {
        return Err(corrupt("recovery source changed during generation"));
    }
    output.write_all(&info.encode())?;
    Ok(info)
}

fn metadata_at_into<R: Read + Seek>(
    records: &mut R,
    offset: u64,
    stripe: u64,
    size: usize,
    buf: &mut Vec<u8>,
) -> Result<bool> {
    buf.resize(size, 0);
    if read_at(records, offset, buf)? != size
        || metadata_hash(stripe, &buf[..size - 32]) != buf[size - 32..]
    {
        return Ok(false);
    }
    Ok(true)
}

/// Reconstruct exact protected bytes, including preamble/slots/trailer. Does not
/// interpret or promote commits. Output MUST be staged and discarded on error.
/// Corrupt/missing blocks consume one erasure each; excess damage rejects.
pub fn repair<R: Read + Seek, P: Read + Seek, W: Write>(
    source: &mut R,
    records: &mut P,
    output: &mut W,
    limits: &RecoveryLimits,
) -> Result<RecoveryReport> {
    let start = Instant::now();
    let info = inspect(records, limits)?;
    if info.source_bytes > limits.max_output_bytes
        || source.seek(SeekFrom::End(0))? > limits.max_source_bytes
    {
        return Err(Error::Limit("recovery source/output"));
    }
    let mut report = RecoveryReport {
        info,
        repaired_data_shards: 0,
        damaged_parity_shards: 0,
        degraded_metadata_copies: 0,
    };
    let gf = Galois::shared();
    let mut offset = HEADER as u64;
    let mut position = 0u64;
    let mut hash = source_hasher();
    let b = info.options.block_size as usize;
    let (max_k, max_m) = info.geometry(0);
    let mut data_buf = vec![0u8; max_k * b];
    let mut eq_buf = vec![0u8; max_m * b];
    let mut parity_scratch = vec![0u8; b];
    let mut meta_a = Vec::with_capacity((max_k + max_m) * 32 + 32);
    let mut meta_z = Vec::with_capacity((max_k + max_m) * 32 + 32);
    let mut missing = Vec::with_capacity(max_m);
    let mut rows = Vec::with_capacity(max_m);
    let mut factors = [0u8; 128];
    for stripe in 0..info.stripes {
        time_check(start, limits)?;
        let (k, m) = info.geometry(stripe);
        let metadata_size = (k + m) * 32 + 32;
        let has_a = metadata_at_into(records, offset, stripe, metadata_size, &mut meta_a)?;
        let has_z = metadata_at_into(
            records,
            offset + metadata_size as u64 + (m * b) as u64,
            stripe,
            metadata_size,
            &mut meta_z,
        )?;
        if has_a && has_z && meta_a != meta_z {
            return Err(corrupt("conflicting recovery metadata"));
        }
        report.degraded_metadata_copies += u64::from(!has_a) + u64::from(!has_z);
        let metadata: &[u8] = if has_a {
            &meta_a
        } else if has_z {
            &meta_z
        } else {
            return Err(corrupt("no intact recovery stripe metadata"));
        };
        let active_data = &mut data_buf[..k * b];
        missing.clear();
        let mut is_missing = [false; 256];
        for col in 0..k {
            let block = &mut active_data[col * b..(col + 1) * b];
            let at = position + (col * b) as u64;
            let n = (info.source_bytes - at).min(b as u64) as usize;
            let read = read_at(source, at, &mut block[..n])?;
            if n < b {
                block[n..].fill(0);
            }
            if read != n || block_hash(stripe, col, block) != metadata[col * 32..(col + 1) * 32] {
                missing.push(col);
                is_missing[col] = true;
            }
        }
        rows.clear();
        for row in 0..m {
            let read = read_at(
                records,
                offset + metadata_size as u64 + (row * b) as u64,
                &mut parity_scratch,
            )?;
            if read != b
                || block_hash(stripe, k + row, &parity_scratch)
                    != metadata[(k + row) * 32..(k + row + 1) * 32]
            {
                report.damaged_parity_shards += 1;
            } else if rows.len() < missing.len() {
                let eq_idx = rows.len();
                eq_buf[eq_idx * b..(eq_idx + 1) * b].copy_from_slice(&parity_scratch);
                rows.push(row);
            }
        }
        if rows.len() < missing.len() {
            return Err(corrupt("recovery redundancy exhausted in stripe"));
        }
        if !missing.is_empty() {
            let matrix: Vec<Vec<u8>> = rows
                .iter()
                .map(|row| {
                    missing
                        .iter()
                        .map(|col| gf.inv((col ^ (k + row)) as u8))
                        .collect()
                })
                .collect();
            let inverse = gf.invert(matrix)?;
            let eq_count = rows.len();
            for col in 0..k {
                if !is_missing[col] {
                    time_check(start, limits)?;
                    let block = &active_data[col * b..(col + 1) * b];
                    for (eq_idx, &row) in rows.iter().enumerate() {
                        factors[eq_idx] = gf.inv((col ^ (k + row)) as u8);
                    }
                    gf.add_scaled_multi(
                        &mut eq_buf[..eq_count * b],
                        eq_count,
                        b,
                        block,
                        &factors[..eq_count],
                    );
                }
            }
            for &col in &missing {
                active_data[col * b..(col + 1) * b].fill(0);
            }
            for j in 0..eq_count {
                time_check(start, limits)?;
                let equation = &eq_buf[j * b..(j + 1) * b];
                for (i, factor) in factors[..missing.len()].iter_mut().enumerate() {
                    *factor = inverse[i][j];
                }
                gf.add_scaled_scattered(
                    active_data,
                    &missing,
                    b,
                    equation,
                    &factors[..missing.len()],
                );
            }
            for &col in &missing {
                let dst = &active_data[col * b..(col + 1) * b];
                if block_hash(stripe, col, dst) != metadata[col * 32..(col + 1) * 32] {
                    return Err(corrupt("reconstructed recovery block digest"));
                }
            }
            report.repaired_data_shards += missing.len() as u64;
        }
        for col in 0..k {
            let block = &active_data[col * b..(col + 1) * b];
            let n = (info.source_bytes - position).min(b as u64) as usize;
            output.write_all(&block[..n])?;
            hash.update(&block[..n]);
            position += n as u64;
        }
        offset += info.stripe_span(k, m);
    }
    if *hash.finalize().as_bytes() != info.source_digest {
        return Err(corrupt(
            "recovered source digest mismatch (wrong or stale records)",
        ));
    }
    time_check(start, limits)?;
    Ok(report)
}

// GF(256), polynomial x^8+x^4+x^3+x^2+1 (0x11d), generator 2.
// Cauchy parity coefficient inv(column XOR (data_count + parity_row)).
struct Galois {
    exp: [u8; 512],
    log: [usize; 256],
}
impl Galois {
    fn shared() -> &'static Self {
        static INSTANCE: std::sync::OnceLock<Galois> = std::sync::OnceLock::new();
        INSTANCE.get_or_init(Self::new)
    }
    fn new() -> Self {
        let mut exp = [0u8; 512];
        let mut log = [0usize; 256];
        let mut x = 1u16;
        for (i, slot) in exp.iter_mut().enumerate().take(255) {
            *slot = x as u8;
            log[x as usize] = i;
            x <<= 1;
            if x & 256 != 0 {
                x ^= 0x11d;
            }
        }
        for i in 255..512 {
            exp[i] = exp[i - 255];
        }
        Self { exp, log }
    }
    #[inline]
    fn mul(&self, a: u8, b: u8) -> u8 {
        if a == 0 || b == 0 {
            0
        } else {
            self.exp[self.log[a as usize] + self.log[b as usize]]
        }
    }
    #[inline]
    fn inv(&self, a: u8) -> u8 {
        debug_assert_ne!(a, 0);
        self.exp[255 - self.log[a as usize]]
    }
    #[inline]
    #[cfg(test)]
    fn xor_slice(dst: &mut [u8], src: &[u8]) {
        for (d, &s) in dst.iter_mut().zip(src.iter()) {
            *d ^= s;
        }
    }
    /// Compute `[src, 2*src, 4*src, ..., 128*src]` over a fixed-width strip in
    /// GF(256) (polynomial 0x11d). Fixed-size loops auto-vectorize cleanly to
    /// 128-bit SIMD (`cmlt`/`and`/`shl`/`eor`) in 100% safe Rust.
    #[inline]
    fn fill_powers<const N: usize>(src: &[u8; N], powers: &mut [[u8; N]; 8]) {
        powers[0] = *src;
        for bit in 1..8 {
            let (prev, next) = powers.split_at_mut(bit);
            let input = &prev[bit - 1];
            let output = &mut next[0];
            for i in 0..N {
                let v = input[i];
                let mask = ((v as i8) >> 7) as u8;
                output[i] = (v << 1) ^ (mask & 0x1d);
            }
        }
    }
    /// Accumulate `src * factors[row]` into `parity[row * block_size..(row + 1) * block_size]`
    /// for all `m` parity rows, computing the 8 GF(256) bit-powers of `src` once per L1 strip.
    fn add_scaled_multi(
        &self,
        parity: &mut [u8],
        m: usize,
        block_size: usize,
        src: &[u8],
        factors: &[u8],
    ) {
        const STRIP: usize = 512;
        debug_assert_eq!(block_size % STRIP, 0);
        debug_assert_eq!(src.len(), block_size);
        let mut powers = [[0u8; STRIP]; 8];
        for off in (0..block_size).step_by(STRIP) {
            let chunk: &[u8; STRIP] = src[off..off + STRIP].try_into().unwrap();
            Self::fill_powers(chunk, &mut powers);
            for (row, &factor) in factors[..m].iter().enumerate() {
                if factor == 0 {
                    continue;
                }
                let dst: &mut [u8; STRIP] = (&mut parity
                    [row * block_size + off..row * block_size + off + STRIP])
                    .try_into()
                    .unwrap();
                let mut f = factor;
                while f != 0 {
                    let bit = f.trailing_zeros() as usize;
                    f &= f - 1;
                    let p = &powers[bit];
                    for i in 0..STRIP {
                        dst[i] ^= p[i];
                    }
                }
            }
        }
    }
    /// Accumulate `src * factors[i]` into `dst[targets[i] * block_size..(targets[i] + 1) * block_size]`
    /// for all scattered target blocks, computing the 8 GF(256) bit-powers of `src` once per L1 strip.
    fn add_scaled_scattered(
        &self,
        dst: &mut [u8],
        targets: &[usize],
        block_size: usize,
        src: &[u8],
        factors: &[u8],
    ) {
        const STRIP: usize = 512;
        debug_assert_eq!(block_size % STRIP, 0);
        debug_assert_eq!(src.len(), block_size);
        let mut powers = [[0u8; STRIP]; 8];
        for off in (0..block_size).step_by(STRIP) {
            let chunk: &[u8; STRIP] = src[off..off + STRIP].try_into().unwrap();
            Self::fill_powers(chunk, &mut powers);
            for (&col, &factor) in targets.iter().zip(factors.iter()) {
                if factor == 0 {
                    continue;
                }
                let out: &mut [u8; STRIP] = (&mut dst
                    [col * block_size + off..col * block_size + off + STRIP])
                    .try_into()
                    .unwrap();
                let mut f = factor;
                while f != 0 {
                    let bit = f.trailing_zeros() as usize;
                    f &= f - 1;
                    let p = &powers[bit];
                    for i in 0..STRIP {
                        out[i] ^= p[i];
                    }
                }
            }
        }
    }
    #[inline]
    #[cfg(test)]
    fn add_scaled(&self, dst: &mut [u8], src: &[u8], factor: u8) {
        if factor == 0 {
            return;
        }
        if factor == 1 {
            Self::xor_slice(dst, src);
            return;
        }
        const STRIP: usize = 512;
        let mut powers = [[0u8; STRIP]; 8];
        let mut d_chunks = dst.chunks_exact_mut(STRIP);
        let mut s_chunks = src.chunks_exact(STRIP);
        for (d, s) in (&mut d_chunks).zip(&mut s_chunks) {
            let chunk: &[u8; STRIP] = s.try_into().unwrap();
            Self::fill_powers(chunk, &mut powers);
            let out: &mut [u8; STRIP] = d.try_into().unwrap();
            let mut f = factor;
            while f != 0 {
                let bit = f.trailing_zeros() as usize;
                f &= f - 1;
                let p = &powers[bit];
                for i in 0..STRIP {
                    out[i] ^= p[i];
                }
            }
        }
        for (a, &b) in d_chunks
            .into_remainder()
            .iter_mut()
            .zip(s_chunks.remainder())
        {
            *a ^= self.mul(factor, b);
        }
    }
    fn invert(&self, mut a: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>> {
        let n = a.len();
        let mut inverse = vec![vec![0; n]; n];
        for (i, row) in inverse.iter_mut().enumerate() {
            row[i] = 1;
        }
        for col in 0..n {
            let pivot = (col..n)
                .find(|&r| a[r][col] != 0)
                .ok_or_else(|| corrupt("singular recovery matrix"))?;
            a.swap(col, pivot);
            inverse.swap(col, pivot);
            let scale = self.inv(a[col][col]);
            for j in 0..n {
                a[col][j] = self.mul(a[col][j], scale);
                inverse[col][j] = self.mul(inverse[col][j], scale);
            }
            for row in 0..n {
                if row != col {
                    let scale = a[row][col];
                    for j in 0..n {
                        a[row][j] ^= self.mul(scale, a[col][j]);
                        inverse[row][j] ^= self.mul(scale, inverse[col][j]);
                    }
                }
            }
        }
        Ok(inverse)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vectorized_gf256_multiply_matches_log_exp_exhaustively() {
        let gf = Galois::shared();
        let mut src = [0u8; 512];
        for (i, slot) in src.iter_mut().enumerate() {
            *slot = (i & 0xff) as u8;
        }
        let mut dst = [0u8; 512];
        for factor in 0..=255u8 {
            dst.fill(0x5a);
            gf.add_scaled(&mut dst, &src, factor);
            for (i, &got) in dst.iter().enumerate() {
                assert_eq!(got, 0x5a ^ gf.mul(factor, src[i]));
            }
        }
        let factors: [u8; 4] = [0, 1, 73, 255];
        let mut parity = vec![0x33u8; 4 * 1024];
        let mut block = vec![0u8; 1024];
        for (i, b) in block.iter_mut().enumerate() {
            *b = ((i * 19 + 7) & 0xff) as u8;
        }
        gf.add_scaled_multi(&mut parity, 4, 1024, &block, &factors);
        for (row, &factor) in factors.iter().enumerate() {
            for (i, &byte) in block.iter().enumerate() {
                assert_eq!(parity[row * 1024 + i], 0x33 ^ gf.mul(factor, byte));
            }
        }
    }

    #[test]
    fn streaming_create_and_vectorized_repair_handle_tiny_and_max_scattered_erasures() {
        use std::io::Cursor;
        // 1. Tiny 1-byte and sub-block 1-stripe files.
        for size in [1usize, 17, 1024, 16_384] {
            let source: Vec<u8> = (0..size).map(|i| ((i * 73 + 11) & 0xff) as u8).collect();
            let mut records = Vec::new();
            let info = create(
                &mut Cursor::new(&source),
                &mut records,
                RecoveryOptions::default(),
                &RecoveryLimits::default(),
            )
            .unwrap();
            assert_eq!(info.stripes, 1);
            let mut damaged = source.clone();
            damaged[0] ^= 0xff;
            let mut repaired = Vec::new();
            let report = repair(
                &mut Cursor::new(&damaged),
                &mut Cursor::new(&records),
                &mut repaired,
                &RecoveryLimits::default(),
            )
            .unwrap();
            assert_eq!(repaired, source);
            assert_eq!(report.repaired_data_shards, 1);
        }

        // 2. Multi-stripe file with maximum m=10 scattered data erasures per stripe.
        let opts = RecoveryOptions {
            block_size: 4096,
            data_shards: 32,
            parity_shards: 6,
        };
        let source_len = 4096 * 40 + 777;
        let source: Vec<u8> = (0usize..source_len)
            .map(|i| ((i.wrapping_mul(131) ^ (i >> 5)) & 0xff) as u8)
            .collect();
        let mut records = Vec::new();
        let info = create(
            &mut Cursor::new(&source),
            &mut records,
            opts,
            &RecoveryLimits::default(),
        )
        .unwrap();
        assert_eq!(info.stripes, 2);

        // Corrupt 6 non-contiguous data blocks in stripe 0 (max recoverable = 6)
        // and 2 in stripe 1 (k=9, m=ceil(9*6/32)=2).
        let mut damaged = source.clone();
        for col in [0, 3, 7, 15, 22, 31] {
            damaged[col * 4096 + 13] ^= 0x55;
        }
        for col in [0, 8] {
            damaged[(32 + col) * 4096 + 5] ^= 0xaa;
        }
        let mut repaired = Vec::new();
        let report = repair(
            &mut Cursor::new(&damaged),
            &mut Cursor::new(&records),
            &mut repaired,
            &RecoveryLimits::default(),
        )
        .unwrap();
        assert_eq!(repaired, source);
        assert_eq!(report.repaired_data_shards, 8);

        // One more damaged block in stripe 0 exceeds parity capacity and must reject.
        damaged[5 * 4096] ^= 1;
        let mut failed = Vec::new();
        assert!(
            repair(
                &mut Cursor::new(&damaged),
                &mut Cursor::new(&records),
                &mut failed,
                &RecoveryLimits::default(),
            )
            .is_err()
        );
    }
}
