use ark_bls12_381::Fr;
use ark_ff::{BigInteger, BigInteger256, One, PrimeField, UniformRand, Zero};
use light_poseidon::{
    bytes_to_prime_field_element_be, bytes_to_prime_field_element_le, validate_bytes_length,
    Poseidon, PoseidonError,
};
use light_poseidon::{PoseidonBytesHasher, PoseidonHasher};
use rand::Rng;

/// Checks the hash of `1` as a prime field element.
#[test]
fn test_poseidon_one() {
    let mut hasher = Poseidon::<Fr>::new_circom(2).unwrap();

    let expected = [
        90, 209, 49, 229, 33, 220, 251, 93, 104, 87, 160, 159, 214, 19, 238, 219, 211, 93, 150,
        105, 24, 1, 174, 96, 207, 93, 240, 75, 177, 191, 160, 114,
    ];

    let input = Fr::from_be_bytes_mod_order(&[1u8]);
    let hash = hasher.hash(&[input, input]).unwrap();

    assert_eq!(hash.into_bigint().to_bytes_be(), expected,);

    let input = Fr::from_be_bytes_mod_order(&[0u8, 1u8]);
    let hash = hasher.hash(&[input, input]).unwrap();

    assert_eq!(hash.into_bigint().to_bytes_be(), expected);

    let input = Fr::from_be_bytes_mod_order(&[0u8, 0u8, 1u8]);
    let hash = hasher.hash(&[input, input]).unwrap();

    assert_eq!(hash.into_bigint().to_bytes_be(), expected);
}

/// Checks the hash of byte slices consistng of ones and twos.
#[test]
fn test_poseidon_bls12_381_x5_fq_input_ones_twos() {
    let input1 = Fr::from_be_bytes_mod_order(&[1u8; 32]);
    let input2 = Fr::from_be_bytes_mod_order(&[2u8; 32]);
    let mut hasher = Poseidon::<Fr>::new_circom(2).unwrap();
    let hash = hasher.hash(&[input1, input2]).unwrap();
    assert_eq!(
        hash.into_bigint().to_bytes_be(),
        [
            82, 215, 37, 31, 178, 171, 84, 86, 188, 49, 20, 255, 148, 69, 24, 203, 183, 254, 204,
            133, 18, 104, 157, 178, 143, 172, 215, 114, 5, 47, 169, 66
        ]
    );

    let hash = hasher.hash_bytes_be(&[&[1u8; 32], &[2u8; 32]]).unwrap();
    assert_eq!(
        hash,
        [
            82, 215, 37, 31, 178, 171, 84, 86, 188, 49, 20, 255, 148, 69, 24, 203, 183, 254, 204,
            133, 18, 104, 157, 178, 143, 172, 215, 114, 5, 47, 169, 66
        ]
    );

    let hash = hasher.hash_bytes_le(&[&[1u8; 32], &[2u8; 32]]).unwrap();
    assert_eq!(
        hash,
        [
            66, 169, 47, 5, 114, 215, 172, 143, 178, 157, 104, 18, 133, 204, 254, 183, 203, 24, 69,
            148, 255, 20, 49, 188, 86, 84, 171, 178, 31, 37, 215, 82
        ]
    )
}

/// Checks thebash of bytes slices consisting of ones and twos, with a custom
/// domain tag.
#[test]
fn test_poseidon_bls12_381_x5_fq_with_domain_tag() {
    let input1 = Fr::from_be_bytes_mod_order(&[1u8; 32]);
    let input2 = Fr::from_be_bytes_mod_order(&[2u8; 32]);
    let mut hasher = Poseidon::<Fr>::with_domain_tag_circom(2, Fr::zero()).unwrap();
    let hash = hasher.hash(&[input1, input2]).unwrap();

    let expected_tag_zero = [
        82, 215, 37, 31, 178, 171, 84, 86, 188, 49, 20, 255, 148, 69, 24, 203, 183, 254, 204, 133,
        18, 104, 157, 178, 143, 172, 215, 114, 5, 47, 169, 66,
    ];

    assert_eq!(hash.into_bigint().to_bytes_be(), expected_tag_zero);

    let mut hasher = Poseidon::<Fr>::with_domain_tag_circom(2, Fr::one()).unwrap();
    let hash = hasher.hash(&[input1, input2]).unwrap();

    assert_ne!(hash.into_bigint().to_bytes_be(), expected_tag_zero);
}

/// Checks the hash of one and two.
#[test]
fn test_poseidon_bls12_381_x5_fq_input_one_two() {
    let input1 = Fr::from_be_bytes_mod_order(&[1]);
    let input2 = Fr::from_be_bytes_mod_order(&[2]);

    let mut hasher = Poseidon::<Fr>::new_circom(2).unwrap();
    let hash = hasher.hash(&[input1, input2]).unwrap();

    assert_eq!(
        hash.into_bigint().to_bytes_le(),
        [
            250, 229, 8, 78, 67, 61, 177, 204, 149, 141, 172, 220, 210, 177, 167, 101, 249, 243,
            203, 207, 249, 197, 254, 191, 117, 43, 150, 14, 11, 49, 184, 63
        ]
    );
}

#[test]
fn test_poseidon_bls12_381_x5_fq_input_random() {
    let input1 = Fr::from_be_bytes_mod_order(&[
        0x06, 0x9c, 0x63, 0x81, 0xac, 0x0b, 0x96, 0x8e, 0x88, 0x1c, 0x91, 0x3c, 0x17, 0xd8, 0x36,
        0x06, 0x7f, 0xd1, 0x5f, 0x2c, 0xc7, 0x9f, 0x90, 0x2c, 0x80, 0x70, 0xb3, 0x6d, 0x28, 0x66,
        0x17, 0xdd,
    ]);
    let input2 = Fr::from_be_bytes_mod_order(&[
        0xc3, 0x3b, 0x60, 0x04, 0x2f, 0x76, 0xc7, 0xfb, 0xd0, 0x5d, 0xb7, 0x76, 0x23, 0xcb, 0x17,
        0xb8, 0x1d, 0x49, 0x41, 0x4b, 0x82, 0xe5, 0x6a, 0x2e, 0xc0, 0x18, 0xf7, 0xa5, 0x5c, 0x3f,
        0x30, 0x0b,
    ]);

    let mut hasher = Poseidon::<Fr>::new_circom(2).unwrap();
    let hash = hasher.hash(&[input1, input2]).unwrap();
    assert_eq!(
        hash.into_bigint().to_bytes_le(),
        [
            53, 224, 109, 55, 218, 196, 220, 144, 145, 234, 223, 247, 26, 200, 222, 54, 210, 132,
            236, 18, 0, 206, 222, 136, 230, 153, 162, 84, 193, 189, 11, 45
        ]
    )
}

/// Check whether providing different number of inputs than supported by the
/// hasher results in an error.
#[test]
fn test_poseidon_bls12_381_x5_fq_too_many_inputs() {
    let mut rng = rand::thread_rng();

    for i in 1..=16 {
        let mut hasher = Poseidon::<Fr>::new_circom(i).unwrap();

        for j in 1..=16 {
            if i != j {
                let inputs: Vec<_> = (0..j).map(|_| Fr::rand(&mut rng)).collect();
                let res = hasher.hash(&inputs);
                assert!(res.is_err());

                let inputs_bytes_be: Vec<_> = inputs
                    .iter()
                    .map(|i| i.into_bigint().to_bytes_be())
                    .collect();
                let inputs_bytes_be: Vec<&[u8]> = inputs_bytes_be.iter().map(|v| &v[..]).collect();
                let res_bytes_be = hasher.hash_bytes_be(&inputs_bytes_be);
                assert!(res_bytes_be.is_err());

                let inputs_bytes_le: Vec<_> = inputs
                    .iter()
                    .map(|i| i.into_bigint().to_bytes_le())
                    .collect();
                let inputs_bytes_le: Vec<&[u8]> = inputs_bytes_le.iter().map(|v| &v[..]).collect();
                let res_bytes_le = hasher.hash_bytes_le(&inputs_bytes_le);
                assert!(res_bytes_le.is_err());
            }
        }
    }
}

/// Check whether `validate_bytes_length` returns an error when an input is a
/// byte slice with greater number of elements than indicated by the modulus.
#[test]
fn test_poseidon_bls12_381_x5_fq_validate_bytes_length() {
    for i in 1..31 {
        let input = vec![1u8; i];
        let res = validate_bytes_length::<Fr>(&input);
        assert!(res.is_err());
    }

    let input = vec![1u8; 32];
    let res = validate_bytes_length::<Fr>(&input).unwrap();
    assert_eq!(res, &input);

    for i in 33..64 {
        let input = vec![1u8; i];
        let res = validate_bytes_length::<Fr>(&input);
        assert!(res.is_err());
    }
}

/// Check whether `validate_bytes_length` returns an error when an input is a
/// byte slice with greater number of elements than indicated by the modulus.
/// Randomize the length.
#[test]
fn test_poseidon_bls12_381_x5_fq_validate_bytes_length_fuzz() {
    let mut rng = rand::thread_rng();

    for _ in 0..100 {
        let len = rng.gen_range(33..524_288_000); // Maximum 500 MB.
        let input = vec![1u8; len];
        let res = validate_bytes_length::<Fr>(&input);

        assert!(res.is_err());
    }
}

/// Checks whether hashes generated by [`PoseidonHasher::hash`],
/// [`PoseidonBytesHasher::hash_bytes_be`] and [`PoseidonBytesHasher::hash_bytes_le`]
/// are the same.
#[test]
fn test_poseidon_bls12_381_x5_fq_bytes() {
    let mut rng = rand::thread_rng();

    for _ in 0..100 {
        for nr_inputs in 1..=16 {
            let mut hasher = Poseidon::<Fr>::new_circom(nr_inputs).unwrap();

            // Hash prime field elements.
            let mut inputs = Vec::with_capacity(nr_inputs);
            for _ in 0..nr_inputs {
                inputs.push(Fr::rand(&mut rng));
            }
            let res = hasher.hash(&inputs).unwrap();

            // Hash big-endian bytes. Ensure that the result is the same.
            let inputs_bytes_be: Vec<_> = inputs
                .iter()
                .map(|i| i.into_bigint().to_bytes_be())
                .collect();
            let inputs_bytes_be: Vec<&[u8]> = inputs_bytes_be.iter().map(|v| &v[..]).collect();
            let res_bytes_be = hasher.hash_bytes_be(&inputs_bytes_be).unwrap();
            assert_eq!(res.into_bigint().to_bytes_be(), res_bytes_be);

            // Hash little-endian bytes. Ensure that the result is the same.
            let inputs_bytes_le: Vec<_> = inputs
                .iter()
                .map(|i| i.into_bigint().to_bytes_le())
                .collect();
            let inputs_bytes_le: Vec<&[u8]> = inputs_bytes_le.iter().map(|v| &v[..]).collect();
            let res_bytes_le = hasher.hash_bytes_le(&inputs_bytes_le).unwrap();
            assert_eq!(res.into_bigint().to_bytes_le(), res_bytes_le);
        }
    }
}

macro_rules! test_bytes_to_prime_field_element {
    ($name:ident, $to_bytes_method:ident, $fn:ident) => {
        /// Checks whether `bytes_to_prime_field_element_*` functions:
        ///
        /// * Are converting the valid byte slices appropriately.
        /// * Are throwing an error if the input is greater or equal to the
        ///   modulus.
        #[test]
        fn $name() {
            // Test conversion of random prime field elements from bytes to `F`.
            let mut rng = rand::thread_rng();
            for _ in 0..100 {
                let f = Fr::rand(&mut rng);
                let f = f.into_bigint().$to_bytes_method();
                let res = $fn::<Fr>(&f);
                assert!(res.is_ok());
            }

            let mut lt = Fr::MODULUS;
            lt.sub_with_borrow(&BigInteger256::from(1u64));
            let lt = lt.$to_bytes_method();
            let res = $fn::<Fr>(&lt);

            assert!(res.is_ok());

            let eq = Fr::MODULUS;
            let eq = eq.$to_bytes_method();
            let res = $fn::<Fr>(&eq);

            assert!(res.is_err());

            let mut gt = Fr::MODULUS;
            gt.add_with_carry(&BigInteger256::from(1u64));
            let gt = gt.$to_bytes_method();
            let res = $fn::<Fr>(&gt);

            assert!(res.is_err());
        }
    };
}

test_bytes_to_prime_field_element!(
    test_poseidon_bls12_381_x5_fq_to_prime_field_element_be,
    to_bytes_be,
    bytes_to_prime_field_element_be
);

test_bytes_to_prime_field_element!(
    test_poseidon_bls12_381_x5_fq_to_prime_field_element_le,
    to_bytes_le,
    bytes_to_prime_field_element_le
);

macro_rules! test_random_input_same_results {
    ($name:ident, $method:ident) => {
        /// Check whether hashing the same input twice, separately, produces the
        /// same results.
        #[test]
        fn $name() {
            let input = [1u8; 32];

            for nr_inputs in 1..=16 {
                let mut hasher = Poseidon::<Fr>::new_circom(nr_inputs).unwrap();

                let mut inputs = Vec::with_capacity(nr_inputs);
                for _ in 0..nr_inputs {
                    inputs.push(input.as_slice());
                }

                let hash1 = hasher.$method(inputs.as_slice()).unwrap();
                let hash2 = hasher.$method(inputs.as_slice()).unwrap();

                assert_eq!(hash1, hash2);
            }
        }
    };
}

test_random_input_same_results!(
    test_poseidon_bls12_381_x5_fq_hash_bytes_be_random_input_same_results,
    hash_bytes_be
);

test_random_input_same_results!(
    test_poseidon_bls12_381_x5_fq_hash_bytes_le_random_input_same_results,
    hash_bytes_le
);

macro_rules! test_invalid_input_length {
    ($name:ident, $method:ident) => {
        /// Checks whether hashing byte slices with number of elements larger
        /// than indicated by modulus returns an error.
        #[test]
        fn $name() {
            let mut rng = rand::thread_rng();

            for _ in 0..100 {
                let len = rng.gen_range(33..524_288_000); // Maximum 500 MB.
                let input = vec![1u8; len];

                for nr_inputs in 1..=16 {
                    let mut hasher = Poseidon::<Fr>::new_circom(nr_inputs).unwrap();

                    let mut inputs = Vec::with_capacity(nr_inputs);
                    for _ in 0..nr_inputs {
                        inputs.push(input.as_slice());
                    }

                    let hash = hasher.$method(inputs.as_slice());
                    assert_eq!(
                        hash,
                        Err(PoseidonError::InvalidInputLength {
                            len,
                            modulus_bytes_len: 32,
                        })
                    );
                }
            }
        }
    };
}

test_invalid_input_length!(
    test_poseidon_bls12_381_x5_fq_hash_bytes_be_invalid_input_length,
    hash_bytes_be
);

test_invalid_input_length!(
    test_poseidon_bls12_381_x5_fq_hash_bytes_le_invalid_input_length,
    hash_bytes_le
);

macro_rules! test_fuzz_input_gte_field_size {
    ($name:ident, $method:ident, $to_bytes_method:ident) => {
        /// Checks whether hashing a byte slice representing an element larger
        /// than modulus returns an error.
        #[test]
        fn $name() {
            let mut greater_than_field_size = Fr::MODULUS;
            let mut rng = rand::thread_rng();
            let random_number = rng.gen_range(0u64..1_000_000u64);
            greater_than_field_size.add_with_carry(&BigInteger256::from(random_number));
            let greater_than_field_size = greater_than_field_size.$to_bytes_method();

            assert_eq!(greater_than_field_size.len(), 32);

            for nr_inputs in 1..=16 {
                let mut hasher = Poseidon::<Fr>::new_circom(nr_inputs).unwrap();

                let mut inputs = Vec::with_capacity(nr_inputs);
                for _ in 0..nr_inputs {
                    inputs.push(&greater_than_field_size[..]);
                }

                let hash = hasher.$method(inputs.as_slice());
                assert_eq!(hash, Err(PoseidonError::InputLargerThanModulus));
            }
        }
    };
}

test_fuzz_input_gte_field_size!(
    test_fuzz_poseidon_bls12_381_fq_hash_bytes_be_input_gt_field_size,
    hash_bytes_be,
    to_bytes_be
);

test_fuzz_input_gte_field_size!(
    test_fuzz_poseidon_bls12_381_fq_hash_bytes_le_input_gt_field_size,
    hash_bytes_le,
    to_bytes_le
);

macro_rules! test_input_gte_field_size {
    ($name:ident, $method:ident, $greater_than_field_size:expr) => {
        /// Checks whether hashing a byte slice representing an element larger
        /// than modulus returns an error.
        #[test]
        fn $name() {
            for nr_inputs in 1..=16 {
                let mut hasher = Poseidon::<Fr>::new_circom(nr_inputs).unwrap();

                let mut inputs = Vec::with_capacity(nr_inputs);
                for _ in 0..nr_inputs {
                    inputs.push(&$greater_than_field_size[..]);
                }

                let hash = hasher.$method(inputs.as_slice());
                assert_eq!(hash, Err(PoseidonError::InputLargerThanModulus));
            }
        }
    };
}

test_input_gte_field_size!(
    test_poseidon_bls12_381_fq_hash_bytes_be_input_gt_field_size_our_check,
    hash_bytes_be,
    [
        115, 237, 167, 83, 41, 157, 125, 72, 51, 57, 216, 8, 9, 161, 216, 5, 83, 189, 164, 2, 255,
        254, 91, 254, 255, 255, 255, 255, 0, 0, 0, 2,
    ]
);

test_input_gte_field_size!(
    test_poseidon_bls12_381_fq_hash_bytes_le_input_gt_field_size_our_check,
    hash_bytes_le,
    [
        2, 0, 0, 0, 255, 255, 255, 255, 254, 91, 254, 255, 2, 164, 189, 83, 5, 216, 161, 9, 8, 216,
        57, 51, 72, 125, 157, 41, 83, 167, 237, 115,
    ]
);

test_input_gte_field_size!(
    test_poseidon_bls12_381_fq_hash_bytes_be_input_gt_field_size,
    hash_bytes_be,
    [
        115, 237, 167, 83, 41, 157, 125, 72, 51, 57, 216, 8, 9, 161, 216, 5, 83, 189, 164, 2, 255,
        254, 91, 254, 255, 255, 255, 255, 0, 0, 0, 2
    ]
);

test_input_gte_field_size!(
    test_poseidon_bls12_381_fq_hash_bytes_le_input_gt_field_size,
    hash_bytes_le,
    [
        2, 0, 0, 0, 255, 255, 255, 255, 254, 91, 254, 255, 2, 164, 189, 83, 5, 216, 161, 9, 8, 216,
        57, 51, 72, 125, 157, 41, 83, 167, 237, 115
    ]
);

macro_rules! test_input_eq_field_size {
    ($name:ident, $method:ident, $to_bytes_method:ident) => {
        /// Checks whether hashing a byte slice representing a modulus returns
        /// an error.
        #[test]
        fn $name() {
            let mut hasher = Poseidon::<Fr>::new_circom(1).unwrap();
            let input = Fr::MODULUS.$to_bytes_method();
            let hash = hasher.$method(&[&input]);
            assert_eq!(hash, Err(PoseidonError::InputLargerThanModulus));
        }
    };
}

test_input_eq_field_size!(test_input_eq_field_size_be, hash_bytes_be, to_bytes_be);
test_input_eq_field_size!(test_input_eq_field_size_le, hash_bytes_le, to_bytes_le);

/// Checks that endianness is honored correctly and produces expected hashes.
#[test]
fn test_endianness() {
    let mut hasher = Poseidon::<Fr>::new_circom(2).unwrap();

    let le_input: &[u8] = &[
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 1,
    ];
    let be_input: &[u8] = &[
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ];

    let hash1 = hasher.hash_bytes_le(&[le_input, le_input]).unwrap();
    let mut hash2 = hasher.hash_bytes_be(&[be_input, be_input]).unwrap();

    assert_ne!(hash1, hash2);

    // Make `hash2` little-endian.
    hash2.reverse();
    assert_eq!(hash1, hash2);

    let one = BigInteger256::from(1u64);
    let le_input = one.to_bytes_le();
    let be_input = one.to_bytes_be();

    let hash3 = hasher.hash_bytes_le(&[&le_input, &le_input]).unwrap();
    let mut hash4 = hasher.hash_bytes_be(&[&be_input, &be_input]).unwrap();

    assert_ne!(hash3, hash4);

    // Make `hash4` little-endian.
    hash4.reverse();
    assert_eq!(hash3, hash4);
}

/// Checks whether providing an empty input results in an error.
#[test]
fn test_empty_input() {
    let empty: &[u8] = &[];
    let non_empty = &[1u8; 32];

    // All inputs empty.
    for nr_inputs in 1..=16 {
        let mut hasher = Poseidon::<Fr>::new_circom(nr_inputs).unwrap();

        let mut inputs = Vec::with_capacity(nr_inputs);
        for _ in 0..nr_inputs {
            inputs.push(empty);
        }

        let hash = hasher.hash_bytes_be(inputs.as_slice());
        assert_eq!(hash, Err(PoseidonError::EmptyInput));

        let hash = hasher.hash_bytes_le(inputs.as_slice());
        assert_eq!(hash, Err(PoseidonError::EmptyInput));
    }

    // One empty input.
    for nr_inputs in 1..=16 {
        let mut hasher = Poseidon::<Fr>::new_circom(nr_inputs).unwrap();

        let mut inputs = Vec::with_capacity(nr_inputs);
        for _ in 0..(nr_inputs - 1) {
            inputs.push(non_empty.as_slice());
        }
        inputs.push(empty);

        let hash = hasher.hash_bytes_be(inputs.as_slice());
        assert_eq!(hash, Err(PoseidonError::EmptyInput));

        let hash = hasher.hash_bytes_le(inputs.as_slice());
        assert_eq!(hash, Err(PoseidonError::EmptyInput));
    }
}

// test cases were created with poseidon-bls12381-circom Poseidon255([1, ...]) for 1 to 16 inputs
const TEST_CASES: [[u8; 32]; 16] = [
    [
        73, 166, 111, 107, 1, 219, 198, 68, 13, 26, 95, 146, 14, 2, 123, 148, 66, 153, 22, 242,
        200, 33, 169, 32, 207, 98, 3, 173, 61, 229, 108, 234,
    ],
    [
        90, 209, 49, 229, 33, 220, 251, 93, 104, 87, 160, 159, 214, 19, 238, 219, 211, 93, 150,
        105, 24, 1, 174, 96, 207, 93, 240, 75, 177, 191, 160, 114,
    ],
    [
        41, 79, 111, 54, 157, 223, 122, 105, 224, 9, 109, 4, 162, 141, 74, 12, 82, 233, 149, 129,
        109, 172, 210, 134, 124, 122, 30, 132, 208, 245, 130, 58,
    ],
    [
        55, 129, 148, 241, 229, 10, 182, 114, 175, 17, 240, 112, 172, 7, 186, 87, 83, 153, 53, 31,
        181, 10, 157, 178, 246, 240, 120, 100, 190, 100, 97, 36,
    ],
    [
        9, 13, 15, 215, 49, 106, 90, 251, 142, 137, 144, 145, 70, 157, 83, 56, 115, 38, 147, 65,
        189, 246, 192, 164, 147, 136, 100, 254, 26, 251, 127, 229,
    ],
    [
        29, 111, 76, 81, 25, 212, 115, 82, 214, 22, 56, 165, 90, 74, 108, 139, 101, 204, 80, 90,
        194, 230, 97, 194, 64, 234, 116, 120, 140, 114, 43, 251,
    ],
    [
        24, 80, 227, 170, 127, 181, 107, 89, 145, 117, 196, 78, 254, 152, 225, 16, 167, 166, 29,
        99, 181, 198, 14, 181, 100, 25, 209, 123, 171, 220, 120, 175,
    ],
    [
        73, 25, 237, 238, 56, 190, 176, 52, 133, 32, 16, 137, 165, 143, 116, 113, 61, 188, 133,
        236, 190, 120, 21, 248, 197, 149, 130, 43, 53, 61, 192, 241,
    ],
    [
        87, 203, 63, 224, 199, 172, 66, 185, 215, 213, 219, 239, 167, 193, 29, 223, 134, 71, 168,
        24, 118, 252, 45, 190, 23, 36, 230, 103, 151, 124, 177, 12,
    ],
    [
        20, 63, 98, 74, 2, 104, 47, 221, 133, 70, 243, 49, 20, 56, 100, 246, 92, 241, 216, 190, 11,
        119, 66, 109, 149, 122, 190, 80, 209, 65, 225, 175,
    ],
    [
        99, 48, 28, 160, 44, 162, 118, 106, 188, 152, 192, 24, 237, 3, 60, 203, 108, 208, 21, 211,
        204, 223, 64, 221, 38, 179, 12, 15, 53, 49, 149, 151,
    ],
    [
        111, 79, 223, 252, 164, 89, 250, 181, 124, 150, 170, 78, 178, 201, 229, 178, 145, 207, 43,
        19, 123, 10, 40, 133, 151, 122, 116, 39, 163, 126, 50, 238,
    ],
    [
        109, 212, 211, 28, 100, 146, 76, 144, 123, 81, 42, 214, 234, 241, 151, 127, 233, 191, 229,
        98, 248, 102, 81, 68, 0, 51, 59, 111, 160, 235, 8, 67,
    ],
    [
        67, 94, 65, 212, 248, 173, 119, 49, 34, 207, 214, 127, 79, 113, 241, 247, 79, 207, 148, 59,
        167, 26, 33, 185, 148, 193, 42, 157, 171, 10, 94, 195,
    ],
    [
        89, 245, 58, 177, 219, 101, 113, 167, 180, 217, 27, 241, 228, 134, 233, 233, 173, 117, 160,
        228, 52, 46, 244, 55, 224, 0, 253, 223, 228, 217, 56, 67,
    ],
    [
        89, 154, 12, 80, 135, 35, 84, 222, 51, 135, 61, 32, 180, 225, 133, 83, 159, 100, 181, 61,
        4, 13, 80, 198, 108, 185, 241, 57, 223, 36, 102, 202,
    ],
];

#[test]
fn test_circom_1_to_16_inputs() {
    let mut inputs = Vec::new();
    let value = [vec![0u8; 31], vec![1u8]].concat();
    for i in 1..=16 {
        inputs.push(value.as_slice());
        let mut hasher = Poseidon::<Fr>::new_circom(i).unwrap();
        let hash = hasher.hash_bytes_be(&inputs[..]).unwrap();
        assert_eq!(hash, TEST_CASES[i - 1]);
    }
    let mut inputs = Vec::new();
    let value = [vec![0u8; 31], vec![2u8]].concat();
    for i in 1..=16 {
        inputs.push(value.as_slice());
        let mut hasher = Poseidon::<Fr>::new_circom(i).unwrap();
        let hash = hasher.hash_bytes_be(&inputs[..]).unwrap();
        assert!(hash != TEST_CASES[i - 1]);
    }
}

/// Poseidon255(2) of field elements 1 and 2, from poseidon-bls12381-circom.
#[test]
fn test_circom_poseidon255_one_two() {
    let mut hasher = Poseidon::<Fr>::new_circom(2).unwrap();
    let hash = hasher.hash(&[Fr::from(1u64), Fr::from(2u64)]).unwrap();
    assert_eq!(
        hash.into_bigint().to_bytes_be(),
        [
            63, 184, 49, 11, 14, 150, 43, 117, 191, 254, 197, 249, 207, 203, 243, 249, 101, 167,
            177, 210, 220, 172, 141, 149, 204, 177, 61, 67, 78, 8, 229, 250
        ]
    );
}

/// Sixteen distinct inputs are accepted.
#[test]
fn test_circom_16_distinct_inputs() {
    let inputs: Vec<Fr> = (1u64..=16).map(Fr::from).collect();
    let mut hasher = Poseidon::<Fr>::new_circom(16).unwrap();
    let hash = hasher.hash(&inputs).unwrap();
    assert_eq!(
        hash.into_bigint().to_bytes_be(),
        [
            57, 41, 138, 138, 253, 207, 169, 47, 58, 174, 226, 255, 195, 92, 116, 79, 132, 143, 69,
            5, 13, 37, 121, 163, 226, 162, 23, 1, 169, 170, 162, 82
        ]
    );
}

/// Checks whether creating a hasher for more than 16 inputs results in an
/// error.
#[test]
fn test_circom_t_gt_16_fails() {
    use light_poseidon::PoseidonError;

    let mut inputs = Vec::new();
    let value = [vec![0u8; 31], vec![1u8]].concat();
    for i in 17..21 {
        inputs.push(value.as_slice());
        let hasher = Poseidon::<Fr>::new_circom(i);
        unsafe {
            assert_eq!(
                hasher.unwrap_err_unchecked(),
                PoseidonError::InvalidWidthCircom {
                    width: i + 1,
                    max_limit: 17
                }
            );
        }
    }
}

/// Checks whether crating a hasher for 0 inputs results in an error.
#[test]
fn test_circom_t_0_fails() {
    use light_poseidon::PoseidonError;
    let hasher = Poseidon::<Fr>::new_circom(0);
    unsafe {
        assert_eq!(
            hasher.unwrap_err_unchecked(),
            PoseidonError::InvalidWidthCircom {
                width: 1,
                max_limit: 17
            }
        );
    }
}

/// Checks whether collision attempts with padding in big-endian inputs is
/// prevented by enforcing the input size.
#[test]
fn test_poseidon_bls12_381_padding_collision_be() {
    let mut hasher = Poseidon::<Fr>::new_circom(2).unwrap();

    // Correct 32-byte inputs with explicit padding.
    let res = hasher.hash_bytes_be(&[
        &[
            0, 0, 0, 1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 1, 1, 1,
        ],
        &[
            0, 0, 0, 1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 1, 1, 1,
        ],
    ]);
    assert!(res.is_ok());

    // Manual attempts to cause collision by passing shorter inputs.
    let res = hasher.hash_bytes_be(&[
        &[
            0, 0, 1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 1, 1,
        ],
        &[
            0, 0, 1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 1, 1,
        ],
    ]);
    assert!(matches!(
        res,
        Err(PoseidonError::InvalidInputLength {
            len: 31,
            modulus_bytes_len: 32
        })
    ));
    let res = hasher.hash_bytes_be(&[
        &[
            0, 1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 1,
        ],
        &[
            0, 1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 1,
        ],
    ]);
    assert!(matches!(
        res,
        Err(PoseidonError::InvalidInputLength {
            len: 30,
            modulus_bytes_len: 32
        })
    ));
    let res = hasher.hash_bytes_be(&[
        &[
            1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        ],
        &[
            1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        ],
    ]);
    assert!(matches!(
        res,
        Err(PoseidonError::InvalidInputLength {
            len: 29,
            modulus_bytes_len: 32
        })
    ));

    // Brute-force attempts to cause collision.
    for ones in 1..31 {
        // Valid 32-byte input.
        let mut input = vec![0; 32];
        for byte in input.iter_mut().rev().take(ones) {
            *byte = 1;
        }
        let res = hasher.hash_bytes_be(&[&input, &input]);
        assert!(res.is_ok());

        // Invalid shorter inputs.
        for len in ones..31 {
            let mut input = vec![0; len];
            for byte in input.iter_mut().rev().take(ones) {
                *byte = 1;
            }
            let res = hasher.hash_bytes_be(&[&input]);
            assert!(matches!(
                res,
                Err(PoseidonError::InvalidInputLength {
                    len: _,
                    modulus_bytes_len: 32
                })
            ));
        }
    }
}

/// Checks whether collision attempts with padding in big-endian inputs is
/// prevented by enforcing the input size.
#[test]
fn test_poseidon_bls12_381_padding_collision_le() {
    let mut hasher = Poseidon::<Fr>::new_circom(2).unwrap();

    // Correct 32-byte inputs with explicit padding.
    let res = hasher.hash_bytes_le(&[
        &[
            1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 0, 0, 0,
        ],
        &[
            1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 0, 0, 0,
        ],
    ]);
    assert!(res.is_ok());

    // Manual attempts to cause collision by passing shorter inputs.
    let res = hasher.hash_bytes_le(&[
        &[
            1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 0, 0,
        ],
        &[
            1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 0, 0,
        ],
    ]);
    assert!(matches!(
        res,
        Err(PoseidonError::InvalidInputLength {
            len: 31,
            modulus_bytes_len: 32
        })
    ));
    let res = hasher.hash_bytes_le(&[
        &[
            1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 0,
        ],
        &[
            1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 0,
        ],
    ]);
    assert!(matches!(
        res,
        Err(PoseidonError::InvalidInputLength {
            len: 30,
            modulus_bytes_len: 32
        })
    ));
    let res = hasher.hash_bytes_le(&[
        &[
            1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        ],
        &[
            1u8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        ],
    ]);
    assert!(matches!(
        res,
        Err(PoseidonError::InvalidInputLength {
            len: 29,
            modulus_bytes_len: 32
        })
    ));

    // Brute-force attempts to cause collision.
    for ones in 1..31 {
        // Valid 32-byte input.
        let mut input = vec![0; 32];
        for byte in input.iter_mut().take(ones) {
            *byte = 1;
        }
        let res = hasher.hash_bytes_le(&[&input, &input]);
        assert!(res.is_ok());

        // Invalid shorter inputs.
        for len in ones..31 {
            let mut input = vec![0; len];
            for byte in input.iter_mut().take(ones) {
                *byte = 1;
            }
            let res = hasher.hash_bytes_le(&[&input]);
            assert!(matches!(
                res,
                Err(PoseidonError::InvalidInputLength {
                    len: _,
                    modulus_bytes_len: 32
                })
            ));
        }
    }
}
