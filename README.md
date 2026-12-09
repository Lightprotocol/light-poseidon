[![Crates.io](https://img.shields.io/crates/v/light-poseidon.svg)](https://crates.io/crates/light-poseidon)
[![Workflow Status](https://github.com/Lightprotocol/light-poseidon/actions/workflows/test.yml/badge.svg)](https://github.com/Lightprotocol/light-poseidon/actions?query=workflow)

# light-poseidon

<!-- cargo-rdme start -->

**light-poseidon** is a [Poseidon](https://eprint.iacr.org/2019/458) hash
implementation in Rust, forked from
[Light Protocol's light-poseidon](https://github.com/Lightprotocol/light-poseidon).

`Poseidon::<ark_bn254::Fr>::new_circom` keeps the original BN254 API and
matches [circomlib](https://github.com/iden3/circomlib) for 1 to 16 inputs.
`Poseidon::<ark_bls12_381::Fr>::new_circom` uses the BLS12-381 scalar field.

## Parameters

Both parameter sets accept 1 to 16 inputs (state width 2 to 17) and use
x^5 S-boxes with 8 full rounds. Partial rounds depend on the curve:

* BN254, from circomlib: *[56, 57, 56, 60, 60, 63, 64, 63, 60, 66, 60, 65, 70, 60, 64, 68]*
* BLS12-381, from [poseidon-bls12381-circom](https://github.com/jmagan/poseidon-bls12381-circom): *[56, 56, 56, 56, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57]*

The hasher can also run with any other parameters supplied by the caller.

Regenerate the Rust constants from the vendored circom file with:

```bash
cargo xtask generate-poseidon-parameters
```

## Output type

[`Poseidon`](https://docs.rs/light-poseidon/latest/light_poseidon/struct.Poseidon.html) type implements two traits which serve the purpose
of returning the calculated hash in different representations:

* [`PoseidonBytesHasher`](https://docs.rs/light-poseidon/latest/light_poseidon/trait.PoseidonBytesHasher.html) with the
  `hash_bytes_be` and `hash_bytes_le` methods which returns a byte array.
* [`PoseidonHasher`](https://docs.rs/light-poseidon/latest/light_poseidon/trait.PoseidonHasher.html) with the `hash` method which returns
  [`ark_ff::PrimeField`](https://docs.rs/ark_ff/latest/ark_ff/fields/prime/trait.PrimeField.html). Might be useful if you want
  to immediately process the result with an another library which works with
  [`ark_ff::PrimeField`](https://docs.rs/ark_ff/latest/ark_ff/fields/prime/trait.PrimeField.html) types.

## Examples

Example with two simple big-endian byte inputs (converted to field elements)
and BN254 parameters provided by the library, with
[`PoseidonBytesHasher`](https://docs.rs/light-poseidon/latest/light_poseidon/trait.PoseidonHasher.html) trait and a byte array
result:

```rust
use light_poseidon::{Poseidon, PoseidonBytesHasher};
use ark_bn254::Fr;

let mut poseidon = Poseidon::<Fr>::new_circom(2).unwrap();

let hash = poseidon.hash_bytes_be(&[&[1u8; 32], &[2u8; 32]]).unwrap();

println!("{:?}", hash);
// Should print:
// [
//     13, 84, 225, 147, 143, 138, 140, 28, 125, 235, 94, 3, 85, 242, 99, 25, 32,
//     123, 132, 254, 156, 162, 206, 27, 38, 231, 53, 200, 41, 130, 25, 144
// ]
```

Example with two simple big-endian byte inputs (converted to field elements)
and BLS12-381 parameters provided by the library, with
[`PoseidonBytesHasher`](https://docs.rs/light-poseidon/latest/light_poseidon/trait.PoseidonHasher.html) trait and a byte array
result:

```rust
use light_poseidon::{Poseidon, PoseidonBytesHasher, parameters::bls12_381_x5};
use ark_bls12_381::Fr;
use ark_ff::{BigInteger, PrimeField};

let mut poseidon = Poseidon::<Fr>::new_circom(2).unwrap();

let hash = poseidon.hash_bytes_be(&[&[1u8; 32], &[2u8; 32]]).unwrap();

println!("{:?}", hash);
// Should print:
// [
//     82, 215, 37, 31, 178, 171, 84, 86, 188, 49, 20, 255, 148, 69, 24, 203, 183, 254,
//     204, 133, 18, 104, 157, 178, 143, 172, 215, 114, 5, 47, 169, 66
// ]
```

With [`PoseidonHasher`](https://docs.rs/light-poseidon/latest/light_poseidon/trait.PoseidonHasher.html) trait and
[`ark_ff::PrimeField`](https://docs.rs/ark_ff/latest/ark_ff/fields/prime/trait.PrimeField.html) result:

```rust
use light_poseidon::{Poseidon, PoseidonHasher, parameters::bls12_381_x5};
use ark_bls12_381::Fr;
use ark_ff::{BigInteger, PrimeField};

let mut poseidon = Poseidon::<Fr>::new_circom(2).unwrap();

let input1 = Fr::from_be_bytes_mod_order(&[1u8; 32]);
let input2 = Fr::from_be_bytes_mod_order(&[2u8; 32]);

let hash = poseidon.hash(&[input1, input2]).unwrap();

// Do something with `hash`.
```

## Implementation

The BN254 and BLS12-381 permutations both use circomlib's optimized `Poseidon`
(round constants `C`, MDS matrix `M`, pre-sparse matrix `P`, and sparse
partial-round matrix `S`). BN254 constants are circomlib's. BLS12-381
constants are the Poseidon255 parameters from poseidon-bls12381-circom,
compressed by that same optimization, so the hashes match `Poseidon255`.
Both are compatible with the
[original SageMath implementation](https://extgit.iaik.tugraz.at/krypto/hadeshash/-/tree/master/).

## Performance

This repository contains a benchmark measuring the performance of this
Poseidon implementation for 1 to 16 random field inputs.

To run them, simply use:

```bash
cargo bench
```

## Security

The original Light Protocol implementation was audited by
[Veridise](https://veridise.com/). You can read that audit report
[here](https://github.com/Lightprotocol/light-poseidon/blob/main/assets/audit.pdf).
This fork keeps that permutation for custom parameters. Both built-in
curves use circomlib's optimized permutation. BN254 uses the circomlib
constants, including widths for 13 to 16 inputs. BLS12-381 uses the
Poseidon255 constants from poseidon-bls12381-circom in that same optimized
form. Those parameter sets were not part of that audit.

<!-- cargo-rdme end -->
