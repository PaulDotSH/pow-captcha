//! Compatibility checks: our bcrypt-base64 salt handling and hashing must be byte-for-byte
//! identical to the `bcrypt` crate (and therefore to bcryptjs, OpenBSD, pyca/bcrypt, ...).

use pow_captcha::difficulty::{bcrypt_b64_decode, bcrypt_b64_encode, decode_salt};

const RAW_SALT: [u8; 16] = [
    38, 113, 212, 141, 108, 213, 195, 166, 201, 38, 20, 13, 47, 40, 104, 18,
];
const SALT_STR: &str = "HlFShUxTu4ZHHfOLJwfmCe";

#[test]
fn salt_encoding_matches_bcrypt_crate() {
    assert_eq!(bcrypt_b64_encode(&RAW_SALT), SALT_STR);
    assert_eq!(bcrypt_b64_decode(SALT_STR).unwrap(), RAW_SALT.to_vec());
    assert_eq!(decode_salt(SALT_STR).unwrap(), RAW_SALT);
    assert!(decode_salt("not a salt string!").is_err());
}

#[test]
fn hash_matches_known_bcrypt_vector() {
    use bcrypt::{Version, hash_with_salt};
    let parts = hash_with_salt("My S3cre7 P@55w0rd!", 5, RAW_SALT).unwrap();
    let hash = parts.format_for_version(Version::TwoB);
    assert_eq!(
        hash,
        "$2b$05$HlFShUxTu4ZHHfOLJwfmCeDj/kuKFKboanXtDJXxCC7aIPTUgxNDe"
    );
    // verify through our own decode path
    let via_ours = hash_with_salt("My S3cre7 P@55w0rd!", 5, decode_salt(SALT_STR).unwrap())
        .unwrap()
        .format_for_version(Version::TwoB);
    assert_eq!(via_ours, hash);
}

#[test]
fn empty_string_vector() {
    // jBCrypt vector: password "" (key bytes [0x00], the NUL the crate appends) cost 6
    use bcrypt::hash_with_salt;
    let salt: [u8; 16] = [
        0x14, 0x4b, 0x3d, 0x69, 0x1a, 0x7b, 0x4e, 0xcf, 0x39, 0xcf, 0x73, 0x5c, 0x7f, 0xa7, 0xa7,
        0x9c,
    ];
    let hash = hash_with_salt(b"", 6, salt).unwrap().to_string();
    assert_eq!(
        hash,
        "$2b$06$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s."
    );
}
