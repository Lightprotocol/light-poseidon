use std::{
    collections::BTreeMap,
    fs::File,
    io::Write,
    path::{Path, PathBuf},
};

use ark_bls12_381::Fr;
use ark_ff::{Field, One, PrimeField, Zero};
use clap::Parser;

#[derive(Debug, Parser)]
pub struct Options {
    /// Path to `poseidon255_constants.circom`. Defaults to the vendored copy.
    #[clap(long)]
    path: Option<PathBuf>,
}

const PARTIAL_ROUNDS: [usize; 16] = [
    56, 56, 56, 56, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57,
];
const FULL_ROUNDS: usize = 8;
const MIN_WIDTH: u8 = 2;
const MAX_WIDTH: u8 = 17;

pub fn generate_parameters(opts: Options) -> Result<(), anyhow::Error> {
    let path = opts
        .path
        .unwrap_or_else(|| PathBuf::from("xtask/poseidon255_constants.circom"));
    let source = std::fs::read_to_string(&path)?;
    let constants = returns_by_width(&extract_function(&source, "CONSTANTS")?)?;
    let matrices = returns_by_width(&extract_function(&source, "MATRIX")?)?;

    let mut code = String::from(
        r#"//! Optimized Poseidon constants for the BLS12-381 scalar field.
//!
//! Round constants and the MDS matrix come from
//! [poseidon-bls12381-circom](https://github.com/jmagan/poseidon-bls12381-circom)
//! (`circuits/poseidon255_constants.circom`). They are rewritten into
//! circomlib's optimized `C`, `M`, `P`, and `S` form by the algorithm in
//! [iden3/circomlib](https://github.com/iden3/circomlib)
//! `src/poseidon_optimize_constants.js`, using this curve's partial-round
//! counts. The permutation matches `Poseidon255`.
//!
//! * x^5 S-boxes
//! * width `2 ≤ t ≤ 17` (1 to 16 inputs)
//! * 8 full rounds
//! * partial rounds `[56, 56, 56, 56, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57]`
pub const FULL_ROUNDS: usize = 8;
pub const PARTIAL_ROUNDS: [usize; 16] = [
    56, 56, 56, 56, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57,
];

use crate::{CircomlibParameters, PoseidonError};
use ark_ff::PrimeField;

/// Returns optimized Poseidon parameters for state width `t`.
pub fn get_poseidon_parameters<F: PrimeField + std::convert::From<ark_ff::BigInteger256>>(
    t: u8,
) -> Result<CircomlibParameters<F>, PoseidonError> {
    match t {
"#,
    );

    for width in MIN_WIDTH..=MAX_WIDTH {
        code.push_str(&format!(
            "        {width} => parameters_for_width_{width}(),\n"
        ));
    }
    code.push_str(
        r#"        width => Err(PoseidonError::InvalidWidthCircom {
            width: width as usize,
            max_limit: 17usize,
        }),
    }
}

"#,
    );

    for width in MIN_WIDTH..=MAX_WIDTH {
        let flat = parse_hex_ints(
            constants
                .get(&width)
                .ok_or_else(|| anyhow::format_err!("missing CONSTANTS({width})"))?,
        )?;
        let rows = split_rows(
            matrices
                .get(&width)
                .ok_or_else(|| anyhow::format_err!("missing MATRIX({width})"))?,
        )?;
        let partial = PARTIAL_ROUNDS[(width - MIN_WIDTH) as usize];
        let expected = width as usize * (FULL_ROUNDS + partial);
        if flat.len() != expected {
            anyhow::bail!(
                "CONSTANTS({width}) has {} elements, expected {expected}",
                flat.len()
            );
        }
        if rows.len() != width as usize || rows.iter().any(|row| row.len() != width as usize) {
            anyhow::bail!("MATRIX({width}) is not {width}x{width}");
        }

        let raw_c: Vec<Fr> = flat.iter().map(fr_from_limbs).collect();
        let raw_m: Vec<Vec<Fr>> = rows
            .iter()
            .map(|row| row.iter().map(fr_from_limbs).collect())
            .collect();
        // circomlib transposes the Sage MDS before compressing it. `Mix` then
        // reads that transpose as `out[i] = sum_j M[j][i] * in[j]`.
        let mds = transpose(&raw_m);
        let compressed = convert_constants(width as usize, &raw_c, &mds, partial);
        let (pre_sparse, sparse) = calculate_ps(&mds, partial);
        let expected_c = width as usize * FULL_ROUNDS + partial;
        let expected_s = partial * (width as usize * 2 - 1);
        if compressed.len() != expected_c || sparse.len() != expected_s {
            anyhow::bail!(
                "optimized CONSTANTS({width}) has {} C and {} S elements",
                compressed.len(),
                sparse.len()
            );
        }

        code.push_str(&format!(
            "fn parameters_for_width_{width}<F: PrimeField + std::convert::From<ark_ff::BigInteger256>>() -> Result<CircomlibParameters<F>, PoseidonError> {{\n"
        ));
        code.push_str("    let c = vec![\n");
        for value in &compressed {
            code.push_str(&emit_field(&fr_limbs(*value)));
        }
        code.push_str("    ];\n    let m = vec![\n");
        for row in &mds {
            code.push_str("        vec![\n");
            for value in row {
                code.push_str(&emit_field(&fr_limbs(*value)));
            }
            code.push_str("        ],\n");
        }
        code.push_str("    ];\n    let p = vec![\n");
        for row in &pre_sparse {
            code.push_str("        vec![\n");
            for value in row {
                code.push_str(&emit_field(&fr_limbs(*value)));
            }
            code.push_str("        ],\n");
        }
        code.push_str("    ];\n    let s = vec![\n");
        for value in &sparse {
            code.push_str(&emit_field(&fr_limbs(*value)));
        }
        code.push_str(&format!(
            "    ];\n    Ok(crate::CircomlibParameters {{\n        c,\n        m,\n        p,\n        s,\n        partial_rounds: PARTIAL_ROUNDS[{}],\n        width: {width},\n    }})\n}}\n\n",
            width - MIN_WIDTH
        ));
    }

    let out = Path::new("./light-poseidon/src/parameters/bls12_381_x5.rs");
    let mut file = File::create(out)?;
    file.write_all(b"// This file is generated by xtask. Do not edit it manually.\n\n")?;
    file.write_all(code.as_bytes())?;
    println!("Poseidon parameters written to {}", out.display());

    generate_bn254_parameters()?;

    let status = std::process::Command::new("cargo")
        .args(["fmt", "-p", "light-poseidon"])
        .status()?;
    if !status.success() {
        anyhow::bail!("cargo fmt failed");
    }
    Ok(())
}

fn emit_field(limbs: &[u64; 4]) -> String {
    format!(
        "            F::from(ark_ff::BigInteger256::new([\n                {},\n                {},\n                {},\n                {},\n            ])),\n",
        limbs[0], limbs[1], limbs[2], limbs[3]
    )
}

fn fr_from_limbs(limbs: &[u64; 4]) -> Fr {
    Fr::from(ark_ff::BigInteger256::new(*limbs))
}

fn fr_limbs(value: Fr) -> [u64; 4] {
    value.into_bigint().0
}

fn transpose(matrix: &[Vec<Fr>]) -> Vec<Vec<Fr>> {
    let n = matrix.len();
    (0..n)
        .map(|column| (0..n).map(|row| matrix[row][column]).collect())
        .collect()
}

fn matrix_inverse(matrix: &[Vec<Fr>]) -> Vec<Vec<Fr>> {
    let m = matrix.len();
    let mut rows = vec![vec![Fr::zero(); m * 2]; m];
    for (i, row) in matrix.iter().enumerate() {
        for (j, value) in row.iter().enumerate() {
            rows[i][j] = *value;
        }
        rows[i][m + i] = Fr::one();
    }
    let n = m * 2;
    let mut pivot_row = 0;
    let mut pivot_col = 0;
    while pivot_row < m && pivot_col < n {
        let mut swap_row = pivot_row;
        while swap_row < m && rows[swap_row][pivot_col].is_zero() {
            swap_row += 1;
        }
        assert!(swap_row < m, "MDS matrix is not invertible");
        rows.swap(pivot_row, swap_row);
        let inv_pivot = rows[pivot_row][pivot_col].inverse().expect("pivot");
        for i in (pivot_row + 1)..m {
            let factor = rows[i][pivot_col] * inv_pivot;
            rows[i][pivot_col] = Fr::zero();
            for j in (pivot_col + 1)..n {
                let scaled = factor * rows[pivot_row][j];
                rows[i][j] -= scaled;
            }
        }
        rows[pivot_row][pivot_col] = Fr::one();
        for j in (pivot_col + 1)..n {
            rows[pivot_row][j] *= inv_pivot;
        }
        pivot_row += 1;
        pivot_col += 1;
    }
    if m >= 2 {
        for i in (0..m - 1).rev() {
            for i2 in (i + 1)..m {
                let factor = rows[i][i2];
                for col in m..n {
                    let scaled = factor * rows[i2][col];
                    rows[i][col] -= scaled;
                }
                rows[i][i2] = Fr::zero();
            }
        }
    }
    rows.into_iter().map(|row| row[m..].to_vec()).collect()
}

fn vec_mul_matrix(vector: &[Fr], matrix: &[Vec<Fr>]) -> Vec<Fr> {
    (0..vector.len())
        .map(|column| {
            let mut acc = Fr::zero();
            for (row, value) in vector.iter().enumerate() {
                acc += *value * matrix[row][column];
            }
            acc
        })
        .collect()
}

fn matrix_mul_vec(matrix: &[Vec<Fr>], vector: &[Fr]) -> Vec<Fr> {
    matrix
        .iter()
        .map(|row| {
            let mut acc = Fr::zero();
            for (value, coeff) in vector.iter().zip(row) {
                acc += *coeff * *value;
            }
            acc
        })
        .collect()
}

fn matrix_mul(left: &[Vec<Fr>], right: &[Vec<Fr>]) -> Vec<Vec<Fr>> {
    let n = left.len();
    let mut out = vec![vec![Fr::zero(); n]; n];
    for i in 0..n {
        for k in 0..n {
            let left_ik = left[i][k];
            if left_ik.is_zero() {
                continue;
            }
            for j in 0..n {
                out[i][j] += left_ik * right[k][j];
            }
        }
    }
    out
}

/// Compress round constants the way `convertConstants` does in circomlib.
fn convert_constants(
    t: usize,
    constants: &[Fr],
    mds: &[Vec<Fr>],
    partial_rounds: usize,
) -> Vec<Fr> {
    let inverse = matrix_inverse(mds);
    let half = FULL_ROUNDS / 2;
    let mut compressed = constants[..t].to_vec();
    for round in 0..(half - 1) {
        let start = (round + 1) * t;
        compressed.extend(vec_mul_matrix(&constants[start..start + t], &inverse));
    }

    let mut partial = Vec::with_capacity(partial_rounds);
    let start = (half + partial_rounds) * t;
    let mut acc = constants[start..start + t].to_vec();
    for round in (half..=half + partial_rounds - 1).rev() {
        let mut pulled = vec_mul_matrix(&acc, &inverse);
        partial.push(pulled[0]);
        pulled[0] = Fr::zero();
        let previous = &constants[round * t..round * t + t];
        for k in 0..t {
            acc[k] = pulled[k] + previous[k];
        }
    }
    compressed.extend(vec_mul_matrix(&acc, &inverse));
    compressed.extend(partial.into_iter().rev());
    for round in (half + partial_rounds)..(FULL_ROUNDS + partial_rounds - 1) {
        let start = (round + 1) * t;
        compressed.extend(vec_mul_matrix(&constants[start..start + t], &inverse));
    }
    compressed
}

/// Factor the partial-round MDS matrices into circomlib's `P` and `S`.
fn calculate_ps(mds: &[Vec<Fr>], partial_rounds: usize) -> (Vec<Vec<Fr>>, Vec<Fr>) {
    let mut sparse = Vec::with_capacity(partial_rounds);
    let mut current = mds.to_vec();
    for _ in 0..partial_rounds {
        let (prime, double_prime) = sparse_factorize(&current);
        sparse.push(double_prime);
        current = matrix_mul(mds, &prime);
    }
    let mut flat = Vec::new();
    for row in sparse.into_iter().rev() {
        flat.extend(row);
    }
    (current, flat)
}

fn sparse_factorize(matrix: &[Vec<Fr>]) -> (Vec<Vec<Fr>>, Vec<Fr>) {
    let n = matrix.len();
    let mut minor = vec![vec![Fr::zero(); n - 1]; n - 1];
    let mut prime = vec![vec![Fr::zero(); n]; n];
    let mut column = vec![Fr::zero(); n - 1];
    for i in 0..n {
        for j in 0..n {
            if i > 0 && j > 0 {
                minor[i - 1][j - 1] = matrix[i][j];
                prime[i][j] = matrix[i][j];
            } else {
                prime[i][j] = if i == 0 && j == 0 {
                    Fr::one()
                } else {
                    Fr::zero()
                };
            }
            if i > 0 && j == 0 {
                column[i - 1] = matrix[i][j];
            }
        }
    }
    let solved = matrix_mul_vec(&matrix_inverse(&minor), &column);
    let mut sparse = Vec::with_capacity(n * 2 - 1);
    sparse.push(matrix[0][0]);
    sparse.extend(solved);
    sparse.extend(matrix[0][1..].iter().copied());
    (prime, sparse)
}

fn width_marker_len(bytes: &[u8]) -> Option<usize> {
    if bytes.first() != Some(&b't') {
        return None;
    }
    let mut i = 1;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i + 1 < bytes.len() && bytes[i] == b'=' && bytes[i + 1] == b'=' {
        Some(i + 2)
    } else {
        None
    }
}

const BN254_PARTIAL_ROUNDS: [usize; 16] = [
    56, 57, 56, 60, 60, 63, 64, 63, 60, 66, 60, 65, 70, 60, 64, 68,
];

fn generate_bn254_parameters() -> Result<(), anyhow::Error> {
    let source = std::fs::read_to_string("xtask/poseidon_constants.circom")?;
    let constants = returns_by_width(&extract_function(&source, "POSEIDON_C")?)?;
    let mds = returns_by_width(&extract_function(&source, "POSEIDON_M")?)?;
    let pre_sparse = returns_by_width(&extract_function(&source, "POSEIDON_P")?)?;
    let sparse = returns_by_width(&extract_function(&source, "POSEIDON_S")?)?;

    let mut code = String::from(
        r#"//! Circomlib Poseidon constants for the BN254 scalar field.
//!
//! Taken from
//! [iden3/circomlib](https://github.com/iden3/circomlib)
//! `circuits/poseidon_constants.circom` (`POSEIDON_C`, `POSEIDON_M`,
//! `POSEIDON_P`, and `POSEIDON_S`). The permutation is the optimized
//! `Poseidon` template in `circuits/poseidon.circom`.
//!
//! * x^5 S-boxes
//! * width `2 ≤ t ≤ 17` (1 to 16 inputs)
//! * 8 full rounds
//! * partial rounds `[56, 57, 56, 60, 60, 63, 64, 63, 60, 66, 60, 65, 70, 60, 64, 68]`
pub const FULL_ROUNDS: usize = 8;
pub const PARTIAL_ROUNDS: [usize; 16] = [
    56, 57, 56, 60, 60, 63, 64, 63, 60, 66, 60, 65, 70, 60, 64, 68,
];

use crate::{CircomlibParameters, PoseidonError};
use ark_ff::PrimeField;

/// Returns circomlib Poseidon parameters for state width `t`.
pub fn get_poseidon_parameters<F: PrimeField + std::convert::From<ark_ff::BigInteger256>>(
    t: u8,
) -> Result<CircomlibParameters<F>, PoseidonError> {
    match t {
"#,
    );

    for width in MIN_WIDTH..=MAX_WIDTH {
        code.push_str(&format!(
            "        {width} => parameters_for_width_{width}(),\n"
        ));
    }
    code.push_str(
        r#"        width => Err(PoseidonError::InvalidWidthCircom {
            width: width as usize,
            max_limit: 17usize,
        }),
    }
}

"#,
    );

    for width in MIN_WIDTH..=MAX_WIDTH {
        let partial = BN254_PARTIAL_ROUNDS[(width - MIN_WIDTH) as usize];
        let c = parse_hex_ints(
            constants
                .get(&width)
                .ok_or_else(|| anyhow::format_err!("missing POSEIDON_C({width})"))?,
        )?;
        let m = split_rows(
            mds.get(&width)
                .ok_or_else(|| anyhow::format_err!("missing POSEIDON_M({width})"))?,
        )?;
        let p = split_rows(
            pre_sparse
                .get(&width)
                .ok_or_else(|| anyhow::format_err!("missing POSEIDON_P({width})"))?,
        )?;
        let s = parse_hex_ints(
            sparse
                .get(&width)
                .ok_or_else(|| anyhow::format_err!("missing POSEIDON_S({width})"))?,
        )?;
        let expected_c = width as usize * FULL_ROUNDS + partial;
        let expected_s = partial * (width as usize * 2 - 1);
        if c.len() != expected_c {
            anyhow::bail!(
                "POSEIDON_C({width}) has {} elements, expected {expected_c}",
                c.len()
            );
        }
        if s.len() != expected_s {
            anyhow::bail!(
                "POSEIDON_S({width}) has {} elements, expected {expected_s}",
                s.len()
            );
        }
        if m.len() != width as usize
            || p.len() != width as usize
            || m.iter().chain(&p).any(|row| row.len() != width as usize)
        {
            anyhow::bail!("POSEIDON_M/P({width}) is not {width}x{width}");
        }

        code.push_str(&format!(
            "fn parameters_for_width_{width}<F: PrimeField + std::convert::From<ark_ff::BigInteger256>>() -> Result<CircomlibParameters<F>, PoseidonError> {{\n"
        ));
        code.push_str("    let c = vec![\n");
        for limbs in &c {
            code.push_str(&emit_field(limbs));
        }
        code.push_str("        ];\n        let m = vec![\n");
        for row in &m {
            code.push_str("            vec![\n");
            for limbs in row {
                code.push_str(&emit_field(limbs));
            }
            code.push_str("            ],\n");
        }
        code.push_str("        ];\n        let p = vec![\n");
        for row in &p {
            code.push_str("            vec![\n");
            for limbs in row {
                code.push_str(&emit_field(limbs));
            }
            code.push_str("            ],\n");
        }
        code.push_str("        ];\n        let s = vec![\n");
        for limbs in &s {
            code.push_str(&emit_field(limbs));
        }
        code.push_str(&format!(
            "        ];\n    Ok(crate::CircomlibParameters {{\n        c,\n        m,\n        p,\n        s,\n        partial_rounds: PARTIAL_ROUNDS[{}],\n        width: {width},\n    }})\n}}\n\n",
            width - MIN_WIDTH
        ));
    }

    let out = Path::new("./light-poseidon/src/parameters/bn254_x5.rs");
    let mut file = File::create(out)?;
    file.write_all(b"// This file is generated by xtask. Do not edit it manually.\n\n")?;
    file.write_all(code.as_bytes())?;
    println!("Poseidon parameters written to {}", out.display());
    Ok(())
}

fn extract_function(source: &str, name: &str) -> Result<String, anyhow::Error> {
    let marker = format!("function {name}(t)");
    let start = source
        .find(&marker)
        .ok_or_else(|| anyhow::format_err!("missing function {name}"))?;
    let rest = &source[start..];
    let brace = rest
        .find('{')
        .ok_or_else(|| anyhow::format_err!("missing body for {name}"))?;
    let body = take_delimited(&rest[brace..], b'{', b'}')?;
    Ok(body[1..body.len() - 1].to_string())
}

fn returns_by_width(body: &str) -> Result<BTreeMap<u8, String>, anyhow::Error> {
    let mut out = BTreeMap::new();
    let bytes = body.as_bytes();
    let mut i = 0;
    while i + 6 < bytes.len() {
        if let Some(marker_len) = width_marker_len(&bytes[i..]) {
            i += marker_len;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let width: u8 = body[start..i].parse()?;
            let ret = body[i..]
                .find("return")
                .ok_or_else(|| anyhow::format_err!("missing return for t = {width}"))?;
            let after = i + ret + "return".len();
            let bracket = body[after..]
                .find('[')
                .ok_or_else(|| anyhow::format_err!("missing array for t = {width}"))?;
            let expr = take_delimited(&body[after + bracket..], b'[', b']')?;
            i = after + bracket + expr.len();
            out.insert(width, expr);
        } else {
            i += 1;
        }
    }
    Ok(out)
}

fn split_rows(array: &str) -> Result<Vec<Vec<[u64; 4]>>, anyhow::Error> {
    let inner = array
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| anyhow::format_err!("matrix is not an array"))?;
    let bytes = inner.as_bytes();
    let mut rows = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            let row = take_delimited(&inner[i..], b'[', b']')?;
            rows.push(parse_hex_ints(&row)?);
            i += row.len();
        } else {
            i += 1;
        }
    }
    Ok(rows)
}

fn parse_hex_ints(source: &str) -> Result<Vec<[u64; 4]>, anyhow::Error> {
    let bytes = source.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    while i + 1 < bytes.len() {
        if bytes[i] == b'0' && bytes[i + 1] == b'x' {
            i += 2;
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                i += 1;
            }
            out.push(hex_to_limbs(&source[start..i])?);
        } else {
            i += 1;
        }
    }
    Ok(out)
}

fn hex_to_limbs(hex_str: &str) -> Result<[u64; 4], anyhow::Error> {
    if hex_str.len() > 64 {
        anyhow::bail!("field element {hex_str} does not fit in 32 bytes");
    }
    let padded = format!("{hex_str:0>64}");
    let raw = hex::decode(&padded)?;
    let mut limbs = [0u64; 4];
    for (i, limb) in limbs.iter_mut().enumerate() {
        let start = 24 - i * 8;
        *limb = u64::from_be_bytes(raw[start..start + 8].try_into().unwrap());
    }
    Ok(limbs)
}

fn take_delimited(source: &str, open: u8, close: u8) -> Result<String, anyhow::Error> {
    let bytes = source.as_bytes();
    if bytes.first() != Some(&open) {
        anyhow::bail!("expected opening delimiter");
    }
    let mut depth = 0i32;
    for (i, byte) in bytes.iter().enumerate() {
        if *byte == open {
            depth += 1;
        } else if *byte == close {
            depth -= 1;
            if depth == 0 {
                return Ok(source[..=i].to_string());
            }
        }
    }
    anyhow::bail!("unbalanced delimiter")
}
