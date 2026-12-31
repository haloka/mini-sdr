/// GF(2^8) finite field arithmetic with primitive polynomial P(x) = x^8 + x^4 + x^3 + x^2 + 1 (`0x11D`).
pub const GF256_PRIMITIVE_POLY: u16 = 0x11D;

const fn build_exp_log_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0_u8; 512];
    let mut log = [0_u8; 256];
    let mut x: u16 = 1;
    let mut i: usize = 0;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if (x & 0x100) != 0 {
            x ^= GF256_PRIMITIVE_POLY;
        }
        i += 1;
    }
    exp[510] = exp[0];
    exp[511] = exp[1];
    (exp, log)
}

const TABLES: ([u8; 512], [u8; 256]) = build_exp_log_tables();
pub const EXP_TABLE: [u8; 512] = TABLES.0;
pub const LOG_TABLE: [u8; 256] = TABLES.1;

const fn build_mul_table() -> [[u8; 256]; 256] {
    let mut tbl = [[0_u8; 256]; 256];
    let mut a: usize = 1;
    while a < 256 {
        let log_a = LOG_TABLE[a] as usize;
        let mut b: usize = 1;
        while b < 256 {
            tbl[a][b] = EXP_TABLE[log_a + LOG_TABLE[b] as usize];
            b += 1;
        }
        a += 1;
    }
    tbl
}

/// 64 KiB L2-resident GF(2^8) multiplication lookup table (zero heap allocation, `#![forbid(unsafe_code)]`).
pub static MUL_TABLE: [[u8; 256]; 256] = build_mul_table();

#[inline]
#[must_use]
pub fn gf_mul(a: u8, b: u8) -> u8 {
    MUL_TABLE[a as usize][b as usize]
}

#[inline]
#[must_use]
pub fn gf_inv(a: u8) -> u8 {
    debug_assert!(a != 0, "GF(2^8) inverse of zero");
    EXP_TABLE[255 - LOG_TABLE[a as usize] as usize]
}

/// Systematic Cauchy generator entry `G[p][j] = gf_inv((k + p) ^ j)`.
#[inline]
#[must_use]
pub fn cauchy_coeff(k: u8, p: u8, j: u8) -> u8 {
    debug_assert!((1..=64).contains(&k) && j < k);
    let x = k.wrapping_add(p) ^ j;
    gf_inv(x)
}

/// Accumulates `dst[i] ^= gf_mul(coeff, src[i])` using the L2-resident `MUL_TABLE[coeff]` row.
#[inline]
pub fn gf_mul_add_slice(dst: &mut [u8], src: &[u8], coeff: u8) {
    debug_assert_eq!(dst.len(), src.len());
    if coeff == 0 {
        return;
    }
    if coeff == 1 {
        for (d, &s) in dst.iter_mut().zip(src.iter()) {
            *d ^= s;
        }
        return;
    }
    let row = &MUL_TABLE[coeff as usize];
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d ^= row[s as usize];
    }
}

/// Inverts an `n x n` square matrix over GF(2^8) via Gauss-Jordan elimination.
pub fn gf_invert_matrix(mat: &[Vec<u8>]) -> Option<Vec<Vec<u8>>> {
    let n = mat.len();
    if n == 0 {
        return Some(Vec::new());
    }
    let mut aug: Vec<Vec<u8>> = Vec::with_capacity(n);
    for (r, row) in mat.iter().enumerate() {
        if row.len() != n {
            return None;
        }
        let mut line = Vec::with_capacity(2 * n);
        line.extend_from_slice(row);
        for c in 0..n {
            line.push(u8::from(r == c));
        }
        aug.push(line);
    }

    for col in 0..n {
        let pivot = (col..n).find(|&r| aug[r][col] != 0)?;
        if pivot != col {
            aug.swap(col, pivot);
        }
        let inv_p = gf_inv(aug[col][col]);
        let inv_row = &MUL_TABLE[inv_p as usize];
        for cell in &mut aug[col] {
            *cell = inv_row[*cell as usize];
        }
        let pivot_row = aug[col].clone();
        for (r, row) in aug.iter_mut().enumerate() {
            if r != col {
                let factor = row[col];
                if factor != 0 {
                    gf_mul_add_slice(row, &pivot_row, factor);
                }
            }
        }
    }

    Some(aug.into_iter().map(|r| r[n..].to_vec()).collect())
}
