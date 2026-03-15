// Verify ECDSA secp256k1 signature and that the signer's address matches expected_address.
// Signature is 64 bytes (r || s); Ethereum address is derived as last 20 bytes of keccak256(pub_key_x || pub_key_y).
fn main(
    pub_key_x: [u8; 32],
    pub_key_y: [u8; 32],
    signature: [u8; 64],
    hashed_message: [u8; 32],
    expected_address: Field,
) {
    let valid =
        std::ecdsa_secp256k1::verify_signature(pub_key_x, pub_key_y, signature, hashed_message);
    assert(valid);

    // Ethereum address = last 20 bytes of keccak256(uncompressed_pubkey) as big-endian Field
    let mut pub_key: [u8; 64] = [0; 64];
    for i in 0..32 {
        pub_key[i] = pub_key_x[i];
        pub_key[32 + i] = pub_key_y[i];
    }
    let hashed_pub_key: [u8; 32] = keccak256::keccak256(pub_key, 64);
    let mut address: Field = 0;
    for i in 0..20 {
        address = (address * 256) + (hashed_pub_key[12 + i] as Field);
    }
    assert(address == expected_address);
}
