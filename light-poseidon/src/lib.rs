//! **light-poseidon** is a [Poseidon](https://eprint.iacr.org/2019/458) hash
//! implementation in Rust, forked from
//! [Light Protocol's light-poseidon](https://github.com/Lightprotocol/light-poseidon).
//!
//! `Poseidon::<ark_bn254::Fr>::new_circom` keeps the original BN254 API and
//! matches [circomlib](https://github.com/iden3/circomlib) for 1 to 16 inputs.
//! `Poseidon::<ark_bls12_381::Fr>::new_circom` uses the BLS12-381 scalar field.
//!
//! # Parameters
//!
//! Both parameter sets accept 1 to 16 inputs (state width 2 to 17) and use
//! x^5 S-boxes with 8 full rounds. Partial rounds depend on the curve:
//!
//! * BN254, from circomlib: *[56, 57, 56, 60, 60, 63, 64, 63, 60, 66, 60, 65, 70, 60, 64, 68]*
//! * BLS12-381, from [poseidon-bls12381-circom](https://github.com/jmagan/poseidon-bls12381-circom): *[56, 56, 56, 56, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57]*
//!
//! The hasher can also run with any other parameters supplied by the caller.
//!
//! Regenerate the Rust constants from the vendored circom files with:
//!
//! ```bash
//! cargo xtask generate-poseidon-parameters
//! ```
//!
//! # Output type
//!
//! [`Poseidon`](crate::Poseidon) type implements two traits which serve the purpose
//! of returning the calculated hash in different representations:
//!
//! * [`PoseidonBytesHasher`](crate::PoseidonBytesHasher) with the
//!   `hash_bytes_be` and `hash_bytes_le` methods which returns a byte array.
//! * [`PoseidonHasher`](crate::PoseidonHasher) with the `hash` method which returns
//!   [`ark_ff::PrimeField`](ark_ff::PrimeField). Might be useful if you want
//!   to immediately process the result with an another library which works with
//!   [`ark_ff::PrimeField`](ark_ff::PrimeField) types.
//!
//! # Examples
//!
//! Example with two simple big-endian byte inputs (converted to field elements)
//! and BLS12-381 parameters provided by the library, with
//! [`PoseidonBytesHasher`](crate::PoseidonHasher) trait and a byte array
//! result:
//!
//! ```rust
//! use light_poseidon::{Poseidon, PoseidonBytesHasher, parameters::bls12_381_x5};
//! use ark_bls12_381::Fr;
//! use ark_ff::{BigInteger, PrimeField};
//!
//! let mut poseidon = Poseidon::<Fr>::new_circom(2).unwrap();
//!
//! let hash = poseidon.hash_bytes_be(&[&[1u8; 32], &[2u8; 32]]).unwrap();
//!
//! println!("{:?}", hash);
//! // Should print:
//! // [
//! //     82, 215, 37, 31, 178, 171, 84, 86, 188, 49, 20, 255, 148, 69, 24, 203, 183, 254,
//! //     204, 133, 18, 104, 157, 178, 143, 172, 215, 114, 5, 47, 169, 66
//! // ]
//! ```
//!
//! The same two inputs with the original BN254 circomlib parameters:
//!
//! ```rust
//! use light_poseidon::{Poseidon, PoseidonBytesHasher};
//! use ark_bn254::Fr;
//!
//! let mut poseidon = Poseidon::<Fr>::new_circom(2).unwrap();
//! let hash = poseidon.hash_bytes_be(&[&[1u8; 32], &[2u8; 32]]).unwrap();
//! assert_eq!(
//!     hash,
//!     [
//!         13, 84, 225, 147, 143, 138, 140, 28, 125, 235, 94, 3, 85, 242, 99, 25, 32, 123,
//!         132, 254, 156, 162, 206, 27, 38, 231, 53, 200, 41, 130, 25, 144
//!     ]
//! );
//! ```
//!
//! With [`PoseidonHasher`](crate::PoseidonHasher) trait and
//! [`ark_ff::PrimeField`](ark_ff::PrimeField) result:
//!
//! ```rust
//! use light_poseidon::{Poseidon, PoseidonHasher, parameters::bls12_381_x5};
//! use ark_bls12_381::Fr;
//! use ark_ff::{BigInteger, PrimeField};
//!
//! let mut poseidon = Poseidon::<Fr>::new_circom(2).unwrap();
//!
//! let input1 = Fr::from_be_bytes_mod_order(&[1u8; 32]);
//! let input2 = Fr::from_be_bytes_mod_order(&[2u8; 32]);
//!
//! let hash = poseidon.hash(&[input1, input2]).unwrap();
//!
//! // Do something with `hash`.
//! ```
//!
//! # Implementation
//!
//! The BN254 and BLS12-381 permutations both use circomlib's optimized
//! `Poseidon` (round constants `C`, MDS matrix `M`, pre-sparse matrix `P`,
//! and sparse partial-round matrix `S`). BN254 constants are circomlib's.
//! BLS12-381 constants are the Poseidon255 parameters from
//! poseidon-bls12381-circom, compressed by that same optimization, so the
//! hashes match `Poseidon255`. Both are compatible with the
//! [original SageMath implementation](https://extgit.iaik.tugraz.at/krypto/hadeshash/-/tree/master/).
//!
//! # Performance
//!
//! This repository contains a benchmark measuring the performance of this
//! Poseidon implementation for 1 to 16 random field inputs.
//!
//! To run them, simply use:
//!
//! ```bash
//! cargo bench
//! ```
//!
//! # Security
//!
//! The original Light Protocol implementation was audited by
//! [Veridise](https://veridise.com/). You can read that audit report
//! [here](https://github.com/Lightprotocol/light-poseidon/blob/main/assets/audit.pdf).
//! This fork keeps that permutation for custom parameters. Both built-in
//! curves use circomlib's optimized permutation. BN254 uses the circomlib
//! constants, including widths for 13 to 16 inputs. BLS12-381 uses the
//! Poseidon255 constants from poseidon-bls12381-circom in that same optimized
//! form. Those parameter sets were not part of that audit.
use ark_ff::{BigInteger, PrimeField, Zero};
use thiserror::Error;

pub mod parameters;

pub const HASH_LEN: usize = 32;
/// Maximum Poseidon state width. Width `t` hashes `t - 1` inputs, so `17`
/// supports 16 inputs.
pub const MAX_X5_LEN: usize = 17;

#[derive(Error, Debug, PartialEq)]
pub enum PoseidonError {
    #[error("Invalid number of inputs: {inputs}. Maximum allowed is {max_limit} ({width} - 1).")]
    InvalidNumberOfInputs {
        inputs: usize,
        max_limit: usize,
        width: usize,
    },
    #[error("Input is an empty slice.")]
    EmptyInput,
    #[error("Invalid length of the input: {len}. The length matching the modulus of the prime field is: {modulus_bytes_len}.")]
    InvalidInputLength {
        len: usize,
        modulus_bytes_len: usize,
    },
    #[error("Failed to convert bytes {bytes:?} into a prime field element")]
    BytesToPrimeFieldElement { bytes: Vec<u8> },
    #[error("Input is larger than the modulus of the prime field.")]
    InputLargerThanModulus,
    #[error("Failed to convert a vector of bytes into an array.")]
    VecToArray,
    #[error("Failed to convert the number of inputs from u64 to u8.")]
    U64Tou8,
    #[error("Failed to convert bytes to BigInt")]
    BytesToBigInt,
    #[error("Invalid width: {width}. Choose a width between 2 and 17 for 1 to 16 inputs.")]
    InvalidWidthCircom { width: usize, max_limit: usize },
}

/// Parameters for the Poseidon hash algorithm.
pub struct PoseidonParameters<F: PrimeField> {
    /// Round constants.
    pub ark: Vec<F>,
    /// MDS matrix.
    pub mds: Vec<Vec<F>>,
    /// Number of full rounds (where S-box is applied to all elements of the
    /// state).
    pub full_rounds: usize,
    /// Number of partial rounds (where S-box is applied only to the first
    /// element of the state).
    pub partial_rounds: usize,
    /// Number of prime fields in the state.
    pub width: usize,
    /// Exponential used in S-box to power elements of the state.
    pub alpha: u64,
}

impl<F: PrimeField> PoseidonParameters<F> {
    pub fn new(
        ark: Vec<F>,
        mds: Vec<Vec<F>>,
        full_rounds: usize,
        partial_rounds: usize,
        width: usize,
        alpha: u64,
    ) -> Self {
        Self {
            ark,
            mds,
            full_rounds,
            partial_rounds,
            width,
            alpha,
        }
    }
}

/// Optimized Poseidon parameters from circomlib (`POSEIDON_C`, `POSEIDON_M`,
/// `POSEIDON_P`, and `POSEIDON_S`).
pub struct CircomlibParameters<F: PrimeField> {
    /// Round constants, laid out the way `poseidon.circom` indexes them.
    pub c: Vec<F>,
    /// MDS matrix.
    pub m: Vec<Vec<F>>,
    /// Matrix applied once, at the boundary between the first full rounds and
    /// the partial rounds.
    pub p: Vec<Vec<F>>,
    /// Sparse partial-round factors.
    pub s: Vec<F>,
    /// Number of partial rounds.
    pub partial_rounds: usize,
    /// Number of prime fields in the state.
    pub width: usize,
}

pub trait PoseidonHasher<F: PrimeField> {
    /// Calculates a Poseidon hash for the given input of prime fields and
    /// returns the result as a prime field.
    ///
    /// # Examples
    ///
    /// Example with two simple big-endian byte inputs (converted to prime
    /// fields) and BLS12-381 parameters provided by the library.
    ///
    /// ```rust
    /// use light_poseidon::{Poseidon, PoseidonHasher, parameters::bls12_381_x5};
    /// use ark_bls12_381::Fr;
    /// use ark_ff::{BigInteger, PrimeField};
    ///
    /// let mut poseidon = Poseidon::<Fr>::new_circom(2).unwrap();
    ///
    /// let input1 = Fr::from_be_bytes_mod_order(&[1u8; 32]);
    /// let input2 = Fr::from_be_bytes_mod_order(&[2u8; 32]);
    ///
    /// let hash = poseidon.hash(&[input1, input2]).unwrap();
    ///
    /// // Do something with `hash`.
    fn hash(&mut self, inputs: &[F]) -> Result<F, PoseidonError>;
}

pub trait PoseidonBytesHasher {
    /// Calculates a Poseidon hash for the given input of big-endian byte slices
    /// and returns the result as a byte array.
    ///
    /// # Examples
    ///
    /// Example with two simple big-endian byte inputs and BLS12-381
    /// parameters provided by the library.
    ///
    /// ```rust
    /// use light_poseidon::{Poseidon, PoseidonBytesHasher, parameters::bls12_381_x5};
    /// use ark_bls12_381::Fr;
    /// use ark_ff::{BigInteger, PrimeField};
    ///
    /// let mut poseidon = Poseidon::<Fr>::new_circom(2).unwrap();
    ///
    /// let hash = poseidon.hash_bytes_be(&[&[1u8; 32], &[2u8; 32]]).unwrap();
    ///
    /// println!("{:?}", hash);
    /// // Should print:
    /// // [
    /// //     82, 215, 37, 31, 178, 171, 84, 86, 188, 49, 20, 255, 148, 69, 24, 203, 183, 254,
    /// //     204, 133, 18, 104, 157, 178, 143, 172, 215, 114, 5, 47, 169, 66
    /// // ]
    /// ```
    ///
    /// # Safety
    ///   
    /// Unlike the
    /// [`PrimeField::from_be_bytes_mod_order`](ark_ff::PrimeField::from_be_bytes_mod_order)
    /// and [`Field::from_random_bytes`](ark_ff::Field::from_random_bytes)
    /// methods, this function ensures that the input byte slice's length exactly matches
    /// the modulus size of the prime field. If the size doesn't match, an error is returned.
    ///
    /// This strict check is designed to prevent unexpected behaviors and collisions
    /// that might occur when using `from_be_bytes_mod_order` or `from_random_bytes`,
    /// which simply take a subslice of the input if it's too large, potentially
    /// leading to collisions.
    fn hash_bytes_be(&mut self, inputs: &[&[u8]]) -> Result<[u8; HASH_LEN], PoseidonError>;
    /// Calculates a Poseidon hash for the given input of little-endian byte
    /// slices and returns the result as a byte array.
    ///
    /// # Examples
    ///
    /// Example with two simple little-endian byte inputs and BLS12-381
    /// parameters provided by the library.
    ///
    /// ```rust
    /// use light_poseidon::{Poseidon, PoseidonBytesHasher, parameters::bls12_381_x5};
    /// use ark_bls12_381::Fr;
    /// use ark_ff::{BigInteger, PrimeField};
    ///
    /// let mut poseidon = Poseidon::<Fr>::new_circom(2).unwrap();
    ///
    /// let hash = poseidon.hash_bytes_le(&[&[1u8; 32], &[2u8; 32]]).unwrap();
    ///
    /// println!("{:?}", hash);
    /// // Should print:
    /// // [
    /// //     66, 169, 47, 5, 114, 215, 172, 143, 178, 157, 104, 18, 133, 204, 254, 183, 203, 24,
    /// //     69, 148, 255, 20, 49, 188, 86, 84, 171, 178, 31, 37, 215, 82
    /// // ]
    /// ```
    ///
    /// # Safety
    ///
    /// Unlike the
    /// [`PrimeField::from_le_bytes_mod_order`](ark_ff::PrimeField::from_le_bytes_mod_order)
    /// and [`Field::from_random_bytes`](ark_ff::Field::from_random_bytes)
    /// methods, this function ensures that the input byte slice's length exactly matches
    /// the modulus size of the prime field. If the size doesn't match, an error is returned.
    ///
    /// This strict check is designed to prevent unexpected behaviors and collisions
    /// that might occur when using `from_be_bytes_mod_order` or `from_random_bytes`,
    /// which simply take a subslice of the input if it's too large, potentially
    /// leading to collisions.
    fn hash_bytes_le(&mut self, inputs: &[&[u8]]) -> Result<[u8; HASH_LEN], PoseidonError>;
}

/// A stateful sponge performing Poseidon hash computation.
pub struct Poseidon<F: PrimeField> {
    params: PoseidonParameters<F>,
    /// Set for the BN254 circomlib permutation. The naive permutation in
    /// `params` is used when this is absent.
    circomlib: Option<CircomlibParameters<F>>,
    domain_tag: F,
    state: Vec<F>,
}

impl<F: PrimeField> Poseidon<F> {
    /// Returns a new Poseidon hasher based on the given parameters.
    ///
    /// Optionally, a domain tag can be provided. If it is not provided, it
    /// will be set to zero.
    pub fn new(params: PoseidonParameters<F>) -> Self {
        Self::with_domain_tag(params, F::zero())
    }

    fn with_domain_tag(params: PoseidonParameters<F>, domain_tag: F) -> Self {
        let width = params.width;
        Self {
            domain_tag,
            params,
            circomlib: None,
            state: Vec::with_capacity(width),
        }
    }

    #[inline(always)]
    fn apply_ark(&mut self, round: usize) {
        self.state.iter_mut().enumerate().for_each(|(i, a)| {
            let c = self.params.ark[round * self.params.width + i];
            *a += c;
        });
    }

    /// Raises `a` to the S-box exponent. `Field::pow` is a generic binary
    /// exponentiation (3 squarings + 2 multiplications for x^5), so the
    /// common exponents get explicit, shorter squaring/multiplication chains.
    #[inline(always)]
    fn sbox(a: F, alpha: u64) -> F {
        match alpha {
            5 => {
                let x2 = a.square();
                let x4 = x2.square();
                x4 * a
            }
            4 => a.square().square(),
            _ => a.pow([alpha]),
        }
    }

    #[inline(always)]
    fn apply_sbox_full(&mut self) {
        let alpha = self.params.alpha;
        self.state.iter_mut().for_each(|a| {
            *a = Self::sbox(*a, alpha);
        });
    }

    #[inline(always)]
    fn apply_sbox_partial(&mut self) {
        self.state[0] = Self::sbox(self.state[0], self.params.alpha);
    }

    #[inline(always)]
    fn apply_mds(&mut self) {
        self.state = self
            .state
            .iter()
            .enumerate()
            .map(|(i, _)| {
                self.state
                    .iter()
                    .zip(self.params.mds[i].as_slice())
                    .fold(F::zero(), |acc, (a, m)| acc + *a * *m)
            })
            .collect();
    }
}

impl<F: PrimeField> PoseidonHasher<F> for Poseidon<F> {
    fn hash(&mut self, inputs: &[F]) -> Result<F, PoseidonError> {
        if self.circomlib.is_some() {
            return self.hash_circomlib(inputs);
        }
        if inputs.len() != self.params.width - 1 {
            return Err(PoseidonError::InvalidNumberOfInputs {
                inputs: inputs.len(),
                max_limit: self.params.width - 1,
                width: self.params.width,
            });
        }

        self.state.push(self.domain_tag);

        for input in inputs {
            self.state.push(*input);
        }

        let all_rounds = self.params.full_rounds + self.params.partial_rounds;
        let half_rounds = self.params.full_rounds / 2;

        // full rounds + partial rounds
        for round in 0..half_rounds {
            self.apply_ark(round);
            self.apply_sbox_full();
            self.apply_mds();
        }

        for round in half_rounds..half_rounds + self.params.partial_rounds {
            self.apply_ark(round);
            self.apply_sbox_partial();
            self.apply_mds();
        }

        for round in half_rounds + self.params.partial_rounds..all_rounds {
            self.apply_ark(round);
            self.apply_sbox_full();
            self.apply_mds();
        }

        let result = self.state[0];
        self.state.clear();
        Ok(result)
    }
}

impl<F: PrimeField> Poseidon<F> {
    /// Circomlib's optimized Poseidon, matching `circuits/poseidon.circom`.
    fn hash_circomlib(&mut self, inputs: &[F]) -> Result<F, PoseidonError> {
        let width = self.circomlib.as_ref().expect("circomlib").width;
        let partial = self.circomlib.as_ref().expect("circomlib").partial_rounds;
        let half = 4;
        if inputs.len() != width - 1 {
            return Err(PoseidonError::InvalidNumberOfInputs {
                inputs: inputs.len(),
                max_limit: width - 1,
                width,
            });
        }

        self.state.push(self.domain_tag);
        for input in inputs {
            self.state.push(*input);
        }
        for i in 0..width {
            let constant = self.circomlib_c(i);
            self.state[i] += constant;
        }

        for round in 0..(half - 1) {
            self.apply_sbox_full();
            let offset = (round + 1) * width;
            for i in 0..width {
                let constant = self.circomlib_c(offset + i);
                self.state[i] += constant;
            }
            self.mix_circomlib(false);
        }

        self.apply_sbox_full();
        let offset = half * width;
        for i in 0..width {
            let constant = self.circomlib_c(offset + i);
            self.state[i] += constant;
        }
        self.mix_circomlib(true);

        for round in 0..partial {
            let mixed = Self::sbox(self.state[0], 5);
            let mixed = mixed + self.circomlib_c((half + 1) * width + round);
            let base = (width * 2 - 1) * round;
            let mut linear = F::zero();
            for i in 0..width {
                let value = if i == 0 { mixed } else { self.state[i] };
                linear += self.circomlib_s(base + i) * value;
            }
            let mut next = vec![linear];
            for i in 1..width {
                let factor = self.circomlib_s(base + width + i - 1);
                next.push(self.state[i] + mixed * factor);
            }
            self.state = next;
        }

        for round in 0..(half - 1) {
            self.apply_sbox_full();
            let offset = (half + 1) * width + partial + round * width;
            for i in 0..width {
                let constant = self.circomlib_c(offset + i);
                self.state[i] += constant;
            }
            self.mix_circomlib(false);
        }

        self.apply_sbox_full();
        let mut result = F::zero();
        for j in 0..width {
            let coeff = self.circomlib_matrix(false, j, 0);
            result += coeff * self.state[j];
        }
        self.state.clear();
        Ok(result)
    }

    fn circomlib_c(&self, index: usize) -> F {
        self.circomlib.as_ref().expect("circomlib").c[index]
    }

    fn circomlib_s(&self, index: usize) -> F {
        self.circomlib.as_ref().expect("circomlib").s[index]
    }

    fn circomlib_matrix(&self, pre_sparse: bool, row: usize, column: usize) -> F {
        let params = self.circomlib.as_ref().expect("circomlib");
        if pre_sparse {
            params.p[row][column]
        } else {
            params.m[row][column]
        }
    }

    /// `out[i] = sum_j matrix[j][i] * state[j]`, matching circomlib `Mix`.
    fn mix_circomlib(&mut self, pre_sparse: bool) {
        let width = self.state.len();
        let mut next = Vec::with_capacity(width);
        for column in 0..width {
            let mut acc = F::zero();
            for row in 0..width {
                let coeff = self.circomlib_matrix(pre_sparse, row, column);
                acc += self.state[row] * coeff;
            }
            next.push(acc);
        }
        self.state = next;
    }
}

macro_rules! impl_hash_bytes {
    ($fn_name:ident, $bytes_to_prime_field_element_fn:ident, $to_bytes_fn:ident) => {
        fn $fn_name(&mut self, inputs: &[&[u8]]) -> Result<[u8; HASH_LEN], PoseidonError> {
            let inputs: Result<Vec<_>, _> = inputs
                .iter()
                .map(|input| validate_bytes_length::<F>(input))
                .collect();
            let inputs = inputs?;
            let inputs: Result<Vec<_>, _> = inputs
                .iter()
                .map(|input| $bytes_to_prime_field_element_fn(input))
                .collect();
            let inputs = inputs?;
            let hash = self.hash(&inputs)?;

            hash.into_bigint()
                .$to_bytes_fn()
                .try_into()
                .map_err(|_| PoseidonError::VecToArray)
        }
    };
}

impl<F: PrimeField> PoseidonBytesHasher for Poseidon<F> {
    impl_hash_bytes!(hash_bytes_le, bytes_to_prime_field_element_le, to_bytes_le);
    impl_hash_bytes!(hash_bytes_be, bytes_to_prime_field_element_be, to_bytes_be);
}

/// Checks whether a slice of bytes is not empty or its length does not exceed
/// the modulus size od the prime field. If it does, an error is returned.
///
/// # Safety
///
/// [`PrimeField::from_be_bytes_mod_order`](ark_ff::PrimeField::from_be_bytes_mod_order)
/// just takes a subslice of the input if it's too large, potentially leading
/// to collisions. The purpose of this function is to prevent them by returning
/// and error. It should be always used before converting byte slices to
/// prime field elements.
pub fn validate_bytes_length<F>(input: &[u8]) -> Result<&[u8], PoseidonError>
where
    F: PrimeField,
{
    let modulus_bytes_len = F::MODULUS_BIT_SIZE.div_ceil(8) as usize;
    if input.is_empty() {
        return Err(PoseidonError::EmptyInput);
    }
    if input.len() != modulus_bytes_len {
        return Err(PoseidonError::InvalidInputLength {
            len: input.len(),
            modulus_bytes_len,
        });
    }
    Ok(input)
}

macro_rules! impl_bytes_to_prime_field_element {
    ($name:ident, $from_bytes_method:ident, $endianess:expr) => {
        #[doc = "Converts a slice of "]
        #[doc = $endianess]
        #[doc = "-endian bytes into a prime field element, \
                 represented by the [`ark_ff::PrimeField`](ark_ff::PrimeField) trait."]
        pub fn $name<F>(input: &[u8]) -> Result<F, PoseidonError>
        where
            F: PrimeField,
        {
            let element = num_bigint::BigUint::$from_bytes_method(input);
            let element = F::BigInt::try_from(element).map_err(|_| PoseidonError::BytesToBigInt)?;

            // In theory, `F::from_bigint` should also perform a check whether input is
            // larger than modulus (and return `None` if it is), but it's not reliable...
            // To be sure, we check it ourselves.
            if element >= F::MODULUS {
                return Err(PoseidonError::InputLargerThanModulus);
            }
            let element = F::from_bigint(element).ok_or(PoseidonError::InputLargerThanModulus)?;

            Ok(element)
        }
    };
}

impl_bytes_to_prime_field_element!(bytes_to_prime_field_element_le, from_bytes_le, "little");
impl_bytes_to_prime_field_element!(bytes_to_prime_field_element_be, from_bytes_be, "big");

impl Poseidon<ark_bn254::Fr> {
    /// BN254 Poseidon compatible with circomlib, for 1 to 16 inputs.
    pub fn new_circom(nr_inputs: usize) -> Result<Self, PoseidonError> {
        Self::with_domain_tag_circom(nr_inputs, ark_bn254::Fr::zero())
    }

    /// Same as [`new_circom`](Self::new_circom), with the capacity element set
    /// to `domain_tag` instead of zero.
    pub fn with_domain_tag_circom(
        nr_inputs: usize,
        domain_tag: ark_bn254::Fr,
    ) -> Result<Self, PoseidonError> {
        let circomlib =
            load_circom_parameters(nr_inputs, parameters::bn254_x5::get_poseidon_parameters)?;
        let width = circomlib.width;
        let partial_rounds = circomlib.partial_rounds;
        Ok(Self {
            params: PoseidonParameters::new(Vec::new(), Vec::new(), 8, partial_rounds, width, 5),
            circomlib: Some(circomlib),
            domain_tag,
            state: Vec::with_capacity(width),
        })
    }
}

impl Poseidon<ark_bls12_381::Fr> {
    /// BLS12-381 Poseidon using circomlib's optimized permutation, for 1 to
    /// 16 inputs.
    pub fn new_circom(nr_inputs: usize) -> Result<Self, PoseidonError> {
        Self::with_domain_tag_circom(nr_inputs, ark_bls12_381::Fr::zero())
    }

    /// Same as [`new_circom`](Self::new_circom), with the capacity element set
    /// to `domain_tag` instead of zero.
    pub fn with_domain_tag_circom(
        nr_inputs: usize,
        domain_tag: ark_bls12_381::Fr,
    ) -> Result<Self, PoseidonError> {
        let circomlib =
            load_circom_parameters(nr_inputs, parameters::bls12_381_x5::get_poseidon_parameters)?;
        let width = circomlib.width;
        let partial_rounds = circomlib.partial_rounds;
        Ok(Self {
            params: PoseidonParameters::new(Vec::new(), Vec::new(), 8, partial_rounds, width, 5),
            circomlib: Some(circomlib),
            domain_tag,
            state: Vec::with_capacity(width),
        })
    }
}

fn load_circom_parameters<T>(
    nr_inputs: usize,
    load: impl FnOnce(u8) -> Result<T, PoseidonError>,
) -> Result<T, PoseidonError> {
    let width = nr_inputs + 1;
    if width > MAX_X5_LEN {
        return Err(PoseidonError::InvalidWidthCircom {
            width,
            max_limit: MAX_X5_LEN,
        });
    }
    let width = u8::try_from(width).map_err(|_| PoseidonError::U64Tou8)?;
    load(width)
}
