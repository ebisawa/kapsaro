// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Known-answer and behavior tests for the X-Wing (MLKEM768-X25519) HPKE suite.
//! Key derivation is pinned to draft-ietf-hpke-pq-03 Appendix A.4 and the KEM
//! itself to the draft-connolly-cfrg-xwing-kem-10 test vector.

use super::{
    derive_keypair, derive_public_key_from_secret, generate_keypair, open_base, seal_base,
    seal_with_rng, KemKeyKind, KemPublicKey, KemSecretKey, XWingKem, XWingPublicKey,
    XWingSecretKey, KEM_SECRET_KEY_SIZE, XWING_ENC_SIZE, XWING_PUBLIC_KEY_SIZE,
};
use crate::crypto::rng::BufferedCryptoRng;
use crate::crypto::types::data::{Aad, Enc, Info, Plaintext};
use hpke::{Deserializable, Kem as KemTrait};

const PQ_IKM_R: &str = "40b788ef18afdd04b04c3c0097298981d17000fbde80f26410af13972c2392a6";
const PQ_SK_RM: &str = "d61fe5a7623cb620e8abfba744d8397c16ba339b6e6d536750f986eb7da0af0a";
const PQ_PK_RM: &str = concat!(
    "dbca2aaf9b531844221bf5b4c3a2a50c557a5ea82686544e8ab211bf12ae3e91",
    "cae13192e66baefa713732c580d5a17d493741593c395f3acdc9c6349e4abd3f",
    "0a46f0f2a7a28c883a783a6111973a272117956e0219858514862b41774590bf",
    "43c173139cb7e1401069428365e77c6fc67dd60a4b412a17a3d1a86f87065598",
    "6c883082ea3bbf2b1386a9800a59335b7c72831b72c28fb966454827d28aa38f",
    "51a67138310607b58c00752bd012e44103c0fc2d3de1284f6c9d1ea659d6579f",
    "c50442f3654b162473cad076cb11c16c159fbee9931fab5014d55550d58d2460",
    "7383e0c8d1f4bf9c44836fccc39c8584f9a15f2a3885353b39e6080f2b1482f2",
    "76beb6726dcfd197ba63bbaab9226f0ba58de627eae2ac60275067fab60520a5",
    "2ea215c8f96293b85256017c3107091fd7cbf53c6379296c175338a1302467aa",
    "8f49a76189e311305256da625fbf0070abc52f2f3b72293298857231e015b720",
    "0b3b18521f4cbc843a82290925a907fb22a0592704d22c21d3520303264cd548",
    "39683fde63872ebb06dbbaad2294bcf525529cdb3937a49bd652261aeb0552ac",
    "39a2d373a5770184ca2abfcaae8321167839c21f75b4f02836727a19ceeac87c",
    "91ce34589badf8728a06c3dfd1643e73087d27b6bd153ba7c09712caa87d4679",
    "82290f76e6227ca095e78ba18e9b8615c184f43180eaa57ef81899f13a5fa700",
    "93ac46210c890f93974f268124bd39b7d2962ed1ea6928fb96cf832df95a9142",
    "b97f3a7703ee899961c352d3d4a103818f1c486642330bb4d8a4f6c7638ac36c",
    "ab66b1b47530a35925dd8a2c2824a407fbcf062b46e03235c333b64cca84cf53",
    "1ea92614b9487ae9dbc6d723120f66ca42b676d75c3cad68a14f351849daa032",
    "e0190b9016b7cb6837065149c5c98b36705112424a07af3b008ea8e33c5d08b3",
    "09d95e1953237db87aad9b7219529481ba97dd67b732d020bdd22b8f6a0b930a",
    "48f9c60c521c7a3b78baa7d9882c2ac8e5e3b12c3a2d11d41c0110b0becb1404",
    "ec99d6754d03aa77e6a785bddb491a0a701b9c7400f3ca864275f74bb350e314",
    "85a03649ca5c2eac3d65e2a562e98a3aeb727e0792157450a163beea8362845a",
    "600ee81888f47e5b6c5c35db7f1355b69a084cc7ba6f4d56b09ab8416b73c5fc",
    "808db150224d7c406e04389ab43a02bcc3a2a3049921b1f9470c74b1a2027942",
    "6d948fe3544069cc1b37e3189a67586ebc9f11c75a5f1a67a3c097d9e6a8abc9",
    "244cf10f314c92b6b1939957b23290ad6043911cbc55a4887f484600fbd11874",
    "8a3f3ad34da5474ae8b5c7d86b0e7468364c408ccab4c057264aa3d1a0c4acb0",
    "f4da6eeb576062b73328b15b0416cd7cda84a969764f54c063c17e6d4b88acd4",
    "0c25d2627908a750a1353169983a0363ab58c3370389e066a9a5da7580239d8a",
    "e77f6d985d9a97498a3a708958868dc53dc581573723c00921c915a50cba27ba",
    "0b653e2d6152312284a6584fc2261f932243f694922f240d2f18c314cb51fb62",
    "0318867eb3bc4b85e47f1d92798ff77bfc495472d9cae08946829a2dd8ab4a37",
    "725524fa24e773915c9b15c3971706ebb6c020b500c3063775790ddac2dd0296",
    "0d3926191a5ad266012dc66d577a2e7b215f58ba789a2636ab34aaf103df986b",
    "fdd5a19f5970fceefe08bc7f6dff9feb9fecf8d580afc5a7881b653c9823ac1f",
);
const XWING_SEED: &str = "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26";
const XWING_ESEED: &str = "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e235b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2";
const XWING_SS: &str = "d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384";
const XWING_PK: &str = concat!(
    "e2236b35a8c24b39b10aa1323a96a919a2ced88400633a7b07131713fc14b2b5",
    "b19cfc3da5fa1a92c49f25513e0fd30d6b1611c9ab9635d7086727a4b7d21d34",
    "244e66969cf15b3b2a785329f61b096b277ea037383479a6b556de7231fe4b7f",
    "a9c9ac24c0699a0018a5253401bacfa905ca816573e56a2d2e067e9b7287533b",
    "a13a937dedb31fa44baced40769923610034ae31e619a170245199b3c5c39864",
    "859fe1b4c9717a07c30495bdfb98a0a002ccf56c1286cef5041dede3c44cf16b",
    "f562c7448518026b3d8b9940680abd38a1575fd27b58da063bfac32c39c30869",
    "374c05c1aeb1898b6b303cc68be455346ee0af699636224a148ca2aea1046311",
    "1c709f69b69c70ce8538746698c4c60a9aef0030c7924ceec42a5d36816f545e",
    "ae13293460b3acb37ea0e13d70e4aa78686da398a8397c08eaf96882113fe4f7",
    "bad4da40b0501e1c753efe73053c87014e8661c33099afe8bede414a5b1aa27d",
    "8392b3e131e9a70c1055878240cad0f40d5fe3cdf85236ead97e2a97448363b2",
    "808caafd516cd25052c5c362543c2517e4acd0e60ec07163009b6425fc32277a",
    "cee71c24bab53ed9f29e74c66a0a3564955998d76b96a9a8b50d1635a4d7a67e",
    "b42df5644d330457293a8042f53cc7a69288f17ed55827e82b28e82665a86a14",
    "fbd96645eca8172c044f83bc0d8c0b4c8626985631ca87af829068f1358963cb",
    "333664ca482763ba3b3bb208577f9ba6ac62c25f76592743b64be519317714cb",
    "4102cb7b2f9a25b2b4f0615de31decd9ca55026d6da0b65111b16fe52feed8a4",
    "87e144462a6dba93728f500b6ffc49e515569ef25fed17aff520507368253525",
    "860f58be3be61c964604a6ac814e6935596402a520a4670b3d284318866593d1",
    "5a4bb01c35e3e587ee0c67d2880d6f2407fb7a70712b838deb96c5d7bf2b44bc",
    "f6038ccbe33fbcf51a54a584fe90083c91c7a6d43d4fb15f48c60c2fd66e0a8a",
    "ad4ad64e5c42bb8877c0ebec2b5e387c8a988fdc23beb9e16c8757781e0a1499",
    "c61e138c21f216c29d076979871caa6942bafc090544bee99b54b16cb9a9a364",
    "d6246d9f42cce53c66b59c45c8f9ae9299a75d15180c3c952151a91b7a107724",
    "29dc4cbae6fcc622fa8018c63439f890630b9928db6bb7f9438ae4065ed34d73",
    "d486f3f52f90f0807dc88dfdd8c728e954f1ac35c06c000ce41a0582580e3bb5",
    "7b672972890ac5e7988e7850657116f1b57d0809aaedec0bede1ae148148311c",
    "6f7e317346e5189fb8cd635b986f8c0bdd27641c584b778b3a911a80be1c9692",
    "ab8e1bbb12839573cce19df183b45835bbb55052f9fc66a1678ef2a36dea7841",
    "1e6c8d60501b4e60592d13698a943b509185db912e2ea10be06171236b327c71",
    "716094c964a68b03377f513a05bcd99c1f346583bb052977a10a12adfc758034",
    "e5617da4c1276585e5774e1f3b9978b09d0e9c44d3bc86151c43aad185712717",
    "340223ac381d21150a04294e97bb13bbda21b5a182b6da969e19a7fd072737fa",
    "8e880a53c2428e3d049b7d2197405296ddb361912a7bcf4827ced611d0c7a7da",
    "104dde4322095339f64a61d5bb108ff0bf4d780cae509fb22c256914193ff734",
    "9042581237d522828824ee3bdfd07fb03f1f942d2ea179fe722f06cc03de5b69",
    "859edb06eff389b27dce59844570216223593d4ba32d9abac8cd049040ef6534",
);
const XWING_CT: &str = concat!(
    "b83aa828d4d62b9a83ceffe1d3d3bb1ef31264643c070c5798927e41fb07914a",
    "273f8f96e7826cd5375a283d7da885304c5de0516a0f0654243dc5b97f8bfeb8",
    "31f68251219aabdd723bc6512041acbaef8af44265524942b902e68ffd23221c",
    "da70b1b55d776a92d1143ea3a0c475f63ee6890157c7116dae3f62bf72f60acd",
    "2bb8cc31ce2ba0de364f52b8ed38c79d719715963a5dd3842d8e8b43ab704e47",
    "59b5327bf027c63c8fa857c4908d5a8a7b88ac7f2be394d93c3706ddd4e698cc",
    "6ce370101f4d0213254238b4a2e8821b6e414a1cf20f6c1244b699046f5a01ca",
    "a0a1a55516300b40d2048c77cc73afba79afeea9d2c0118bdf2adb8870dc328c",
    "5516cc45b1a2058141039e2c90a110a9e16b318dfb53bd49a126d6b73f215787",
    "517b8917cc01cabd107d06859854ee8b4f9861c226d3764c87339ab16c3667d2",
    "f49384e55456dd40414b70a6af841585f4c90c68725d57704ee8ee7ce6e2f9be",
    "582dbee985e038ffc346ebfb4e22158b6c84374a9ab4a44e1f91de5aac5197f8",
    "9bc5e5442f51f9a5937b102ba3beaebf6e1c58380a4a5fedce4a4e5026f88f52",
    "8f59ffd2db41752b3a3d90efabe463899b7d40870c530c8841e8712b733668ed",
    "033adbfafb2d49d37a44d4064e5863eb0af0a08d47b3cc888373bc05f7a33b84",
    "1bc2587c57eb69554e8a3767b7506917b6b70498727f16eac1a36ec8d8cfaf75",
    "1549f2277db277e8a55a9a5106b23a0206b4721fa9b3048552c5bd5b594d6e24",
    "7f38c18c591aea7f56249c72ce7b117afcc3a8621582f9cf71787e183dee0936",
    "7976e98409ad9217a497df888042384d7707a6b78f5f7fb8409e3b5351753734",
    "61b776002d799cbad62860be70573ecbe13b246e0da7e93a52168e0fb6a9756b",
    "895ef7f0147a0dc81bfa644b088a9228160c0f9acf1379a2941cd28c06ebc80e",
    "44e17aa2f8177010afd78a97ce0868d1629ebb294c5151812c583daeb8868522",
    "0f4da9118112e07041fcc24d5564a99fdbde28869fe0722387d7a9a4d16e1cc8",
    "555917e09944aa5ebaaaec2cf62693afad42a3f518fce67d273cc6c9fb5472b3",
    "80e8573ec7de06a3ba2fd5f931d725b493026cb0acbd3fe62d00e4c790d965d7",
    "a03a3c0b4222ba8c2a9a16e2ac658f572ae0e746eafc4feba023576f08942278",
    "a041fb82a70a595d5bacbf297ce2029898a71e5c3b0d1c6228b485b1ade509b3",
    "5fbca7eca97b2132e7cb6bc465375146b7dceac969308ac0c2ac89e7863eb894",
    "3015b24314cafb9c7c0e85fe543d56658c213632599efabfc1ec49dd8c88547b",
    "b2cc40c9d38cbd3099b4547840560531d0188cd1e9c23a0ebee0a03d5577d66b",
    "1d2bcb4baaf21cc7fef1e03806ca96299df0dfbc56e1b2b43e4fc20c37f834c4",
    "af62127e7dae86c3c25a2f696ac8b589dec71d595bfbe94b5ed4bc07d800b330",
    "796fda89edb77be0294136139354eb8cd37591578f9c600dd9be8ec6219fdd50",
    "7adf3397ed4d68707b8d13b24ce4cd8fb22851bfe9d632407f31ed6f7cb1600d",
    "e56f17576740ce2a32fc5145030145cfb97e63e0e41d354274a079d3e6fb2e15",
);

fn hex_bytes(value: &str) -> Vec<u8> {
    hex::decode(value).unwrap()
}

fn xwing_secret_from_seed() -> KemSecretKey {
    let seed: [u8; KEM_SECRET_KEY_SIZE] = hex_bytes(XWING_SEED).try_into().unwrap();
    KemSecretKey::XWing(XWingSecretKey::from_bytes(seed))
}

fn sample_info() -> Info {
    Info::from(b"kapsaro test info".to_vec())
}

fn sample_aad() -> Aad {
    Aad::from(b"kapsaro test aad".to_vec())
}

fn sample_plaintext() -> Plaintext {
    Plaintext::from(b"master key material".to_vec())
}

fn public_key_bytes(public_key: &KemPublicKey) -> Vec<u8> {
    match public_key {
        KemPublicKey::X25519(key) => key.as_bytes().to_vec(),
        KemPublicKey::XWing(key) => key.as_bytes().to_vec(),
    }
}

#[test]
fn test_published_vector_lengths() {
    assert_eq!(hex_bytes(PQ_IKM_R).len(), 32);
    assert_eq!(hex_bytes(PQ_SK_RM).len(), KEM_SECRET_KEY_SIZE);
    assert_eq!(hex_bytes(PQ_PK_RM).len(), XWING_PUBLIC_KEY_SIZE);
    assert_eq!(hex_bytes(XWING_SEED).len(), KEM_SECRET_KEY_SIZE);
    assert_eq!(hex_bytes(XWING_ESEED).len(), 64);
    assert_eq!(hex_bytes(XWING_PK).len(), XWING_PUBLIC_KEY_SIZE);
    assert_eq!(hex_bytes(XWING_CT).len(), XWING_ENC_SIZE);
    assert_eq!(hex_bytes(XWING_SS).len(), 32);
}

/// draft-ietf-hpke-pq-03 A.4: DeriveKeyPair(ikmR) for kem_id 25722.
#[test]
fn test_derive_keypair_matches_the_hpke_pq_a4_vector() {
    let (secret_key, public_key) = derive_keypair(KemKeyKind::XWing, &hex_bytes(PQ_IKM_R)).unwrap();

    let KemSecretKey::XWing(secret_key) = secret_key else {
        panic!("expected an X-Wing secret key");
    };
    assert_eq!(hex::encode(secret_key.as_bytes()), PQ_SK_RM);
    assert_eq!(hex::encode(public_key_bytes(&public_key)), PQ_PK_RM);
}

/// draft-connolly-cfrg-xwing-kem-10 vector 1: the seed derives the published key.
#[test]
fn test_derive_public_key_matches_the_xwing_vector() {
    let public_key = derive_public_key_from_secret(&xwing_secret_from_seed()).unwrap();

    assert_eq!(hex::encode(public_key_bytes(&public_key)), XWING_PK);
}

/// Injecting the published eseed as the sender randomness reproduces the published
/// ciphertext, and the HPKE-level shared secret equals the published `ss`.
#[test]
fn test_seal_with_published_eseed_reproduces_the_xwing_ciphertext() {
    let public_key = XWingPublicKey::from_slice(&hex_bytes(XWING_PK)).unwrap();
    let eseed: [u8; 64] = hex_bytes(XWING_ESEED).try_into().unwrap();

    let (enc, _) = seal_with_rng::<XWingKem, 64>(
        public_key.as_bytes(),
        &sample_info(),
        &sample_aad(),
        &sample_plaintext(),
        BufferedCryptoRng::from_fixed_bytes(eseed),
    )
    .unwrap();

    assert_eq!(hex::encode(enc.as_bytes()), XWING_CT);
    let secret_key =
        <XWingKem as KemTrait>::PrivateKey::from_bytes(&hex_bytes(XWING_SEED)).unwrap();
    let encapped = <XWingKem as KemTrait>::EncappedKey::from_bytes(enc.as_bytes()).unwrap();
    let shared_secret = XWingKem::decap(&secret_key, None, &encapped).unwrap();
    assert_eq!(hex::encode(shared_secret.0.as_slice()), XWING_SS);
}

#[test]
fn test_open_base_opens_a_deterministically_sealed_xwing_message() {
    let public_key = XWingPublicKey::from_slice(&hex_bytes(XWING_PK)).unwrap();
    let eseed: [u8; 64] = hex_bytes(XWING_ESEED).try_into().unwrap();
    let (enc, ciphertext) = seal_with_rng::<XWingKem, 64>(
        public_key.as_bytes(),
        &sample_info(),
        &sample_aad(),
        &sample_plaintext(),
        BufferedCryptoRng::from_fixed_bytes(eseed),
    )
    .unwrap();

    let opened = open_base(
        &xwing_secret_from_seed(),
        &enc,
        &sample_info(),
        &sample_aad(),
        &ciphertext,
    )
    .unwrap();

    assert_eq!(Plaintext::as_bytes(&opened), b"master key material");
}

#[test]
fn test_seal_with_a_mismatched_rng_size_is_rejected() {
    let public_key = XWingPublicKey::from_slice(&hex_bytes(XWING_PK)).unwrap();

    let result = seal_with_rng::<XWingKem, 32>(
        public_key.as_bytes(),
        &sample_info(),
        &sample_aad(),
        &sample_plaintext(),
        BufferedCryptoRng::from_fixed_bytes([1u8; 32]),
    );

    assert!(result.is_err());
}

#[test]
fn test_seal_and_open_round_trip_for_both_kinds() {
    for kind in [KemKeyKind::X25519, KemKeyKind::XWing] {
        let (secret_key, public_key) = generate_keypair(kind).unwrap();

        let (enc, ciphertext) = seal_base(
            &public_key,
            &sample_info(),
            &sample_aad(),
            &sample_plaintext(),
        )
        .unwrap();
        let opened = open_base(
            &secret_key,
            &enc,
            &sample_info(),
            &sample_aad(),
            &ciphertext,
        )
        .unwrap();

        assert_eq!(Plaintext::as_bytes(&opened), b"master key material");
    }
}

#[test]
fn test_enc_size_follows_the_key_kind() {
    let (_, x25519_public) = generate_keypair(KemKeyKind::X25519).unwrap();
    let (_, xwing_public) = generate_keypair(KemKeyKind::XWing).unwrap();

    let (x25519_enc, _) = seal_base(
        &x25519_public,
        &sample_info(),
        &sample_aad(),
        &sample_plaintext(),
    )
    .unwrap();
    let (xwing_enc, _) = seal_base(
        &xwing_public,
        &sample_info(),
        &sample_aad(),
        &sample_plaintext(),
    )
    .unwrap();

    assert_eq!(x25519_enc.as_bytes().len(), 32);
    assert_eq!(xwing_enc.as_bytes().len(), XWING_ENC_SIZE);
}

#[test]
fn test_open_base_rejects_a_modified_aad_for_both_kinds() {
    for kind in [KemKeyKind::X25519, KemKeyKind::XWing] {
        let (secret_key, public_key) = generate_keypair(kind).unwrap();
        let (enc, ciphertext) = seal_base(
            &public_key,
            &sample_info(),
            &sample_aad(),
            &sample_plaintext(),
        )
        .unwrap();

        let result = open_base(
            &secret_key,
            &enc,
            &sample_info(),
            &Aad::from(b"other aad".to_vec()),
            &ciphertext,
        );

        assert!(result.is_err());
    }
}

#[test]
fn test_open_base_rejects_an_enc_of_the_other_kind() {
    let (x25519_secret, x25519_public) = generate_keypair(KemKeyKind::X25519).unwrap();
    let (xwing_secret, xwing_public) = generate_keypair(KemKeyKind::XWing).unwrap();
    let (xwing_enc, xwing_ct) = seal_base(
        &xwing_public,
        &sample_info(),
        &sample_aad(),
        &sample_plaintext(),
    )
    .unwrap();
    let (x25519_enc, x25519_ct) = seal_base(
        &x25519_public,
        &sample_info(),
        &sample_aad(),
        &sample_plaintext(),
    )
    .unwrap();

    let xwing_enc_x25519_key = open_base(
        &x25519_secret,
        &xwing_enc,
        &sample_info(),
        &sample_aad(),
        &xwing_ct,
    );
    let x25519_enc_xwing_key = open_base(
        &xwing_secret,
        &x25519_enc,
        &sample_info(),
        &sample_aad(),
        &x25519_ct,
    );

    assert!(xwing_enc_x25519_key.is_err());
    assert!(x25519_enc_xwing_key.is_err());
}

#[test]
fn test_open_base_rejects_a_truncated_xwing_enc() {
    let (secret_key, public_key) = generate_keypair(KemKeyKind::XWing).unwrap();
    let (enc, ciphertext) = seal_base(
        &public_key,
        &sample_info(),
        &sample_aad(),
        &sample_plaintext(),
    )
    .unwrap();
    let truncated = Enc::from(enc.as_bytes()[..XWING_ENC_SIZE - 1].to_vec());

    let result = open_base(
        &secret_key,
        &truncated,
        &sample_info(),
        &sample_aad(),
        &ciphertext,
    );

    assert!(result.is_err());
}

#[test]
fn test_generate_keypair_returns_the_requested_kind() {
    for kind in [KemKeyKind::X25519, KemKeyKind::XWing] {
        let (secret_key, public_key) = generate_keypair(kind).unwrap();

        assert_eq!(secret_key.kind(), kind);
        assert_eq!(public_key.kind(), kind);
    }
}

#[test]
fn test_derive_public_key_reproduces_the_generated_public_key() {
    for kind in [KemKeyKind::X25519, KemKeyKind::XWing] {
        let (secret_key, public_key) = generate_keypair(kind).unwrap();

        let derived = derive_public_key_from_secret(&secret_key).unwrap();

        assert!(derived == public_key);
    }
}

#[test]
fn test_derive_keypair_is_deterministic() {
    let first = derive_keypair(KemKeyKind::XWing, b"fixed input keying material").unwrap();
    let second = derive_keypair(KemKeyKind::XWing, b"fixed input keying material").unwrap();

    assert!(first.1 == second.1);
}
