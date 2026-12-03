// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Known-answer and behavior tests for the X-Wing (MLKEM768-X25519) HPKE suite.
//! The full HPKE suite is pinned to draft-ietf-hpke-pq-05 Appendix A.5 and the
//! KEM itself to the draft-connolly-cfrg-xwing-kem-11 test vector.

use super::{
    derive_keypair, derive_public_key_from_secret, generate_keypair, open_base, seal_base,
    seal_with_rng, KemKeyKind, KemPublicKey, KemSecretKey, XWingKem, XWingPublicKey,
    XWingSecretKey, KEM_SECRET_KEY_SIZE, XWING_ENC_SIZE, XWING_PUBLIC_KEY_SIZE,
};
use crate::crypto::rng::BufferedCryptoRng;
use crate::crypto::types::data::{Aad, Ciphertext, Enc, Info, Plaintext};
use hpke::{Deserializable, Kem as KemTrait};

const A5_INFO: &str = concat!(
    "3466363436353230366636653230363132303437373236353633363936313665",
    "3230353537323665",
);
const A5_IKM_R: &str = "c8575d137deab99ac98fb0873048c83c3a1f47ef5b409f609c0ca652f58c83e0";
const A5_SK_RM: &str = "b6bfa0299b955e85224df2e468f29eeab377ff3b96d4462b39447a22d32b91be";
const A5_PK_RM: &str = concat!(
    "d3d102410970b8bab2984008669914490c95dea2c2ae331ca229aaf3609a6d5a",
    "cbd60a9ecdd71cd462c08300c474e318b554675679b6d4e1bb1a76269a7a87e6",
    "8335ba54593239290f35b65e5aa0d3352933339336e83260125e10ac21c97b40",
    "cff8385a18b2b7d62436377a13b00c27d22fea4176ff76ab80970ff0e26101c2",
    "45b7c33dcaa420da8ab4df41b88985c6f3845e5a5364e7d7a74ae764c175bd46",
    "2017cbbc5f684a7e4494391d050b83ba9ba66347774c707658c5cfe481a8c20e",
    "fc670314d7569a4793625abfd6579435b31886f80924c88c9a4011a0c58b6fe8",
    "5c5330ca27aa80ffcc58d3ac6a759897b44893bf8b520802b4d7d56bc24976ba",
    "32c070f0cc7fd88c19e958de0b8fe93a7669b5bb8cf80a88e6aa827924cb1659",
    "fe6177023611ddd30eb913ad8b2c08fc8209bb9719c61450518881ca5b12b8c7",
    "3ba3c27824773b5ec6571df41b277555d9aa8f566444614a8473d3b1a5e997af",
    "066ae1f355338302952281c82ba94f50a22e9ba55a56193d1a3f4b5365f7eb2c",
    "a81cb4573c33d1d9861cac8d4cf327c0393ab0c0b02572bbc3821bedb45d4025",
    "7e1f7643796786fcf50126eb136b35737794168a15643973639f6b6f3dd945d3",
    "ac6a5ab96e5d4b8fdcc54809053828610ee3a56bf4c84447147a9ca5745d5c05",
    "e3d9cfa659bb4c4c8f2e006826c27633a120c32151deaa2a98bc9578232b5186",
    "04a5186fc7ac6a1e594b09106418eb1aa1ec6b44fabeae5105d75531b9279b07",
    "f6277ab297a5ea77d2383154bcb9db8a08fbb10522987d63c99958a774160333",
    "f5f208567a311464b59ebb8cc8375a1f02470de68bad55c8e5184c8c4a0dcd45",
    "bfb59995f4c48ecf947896126830818aca48c0749c057b6591d381922d8bb593",
    "e09d4bb7b6b046179c16a1d6b4149fb1cee31b6b9a015cca526cfac8bf060c69",
    "9e751c9456c26d832d58926032bb78ffa44d0d024f7a417e1b452f1f779d49c8",
    "6e0784ab97686acb025c90f9893cc13bfc9186f0e9946ba498eb15a6684828bc",
    "0ca91482ce91dc4c12d0ce4b936e2556aebdc48cede6adcc066e78895086b493",
    "16725d9a0987ca75a7e00b0bbe909397389fead7a8ff73bf94bb4272b27b9354",
    "bdbf3777a978024d074a45077ed0435b8b845e4481139b39ad1276973fd1cd8b",
    "1cc6e27b16998a7d6295c98347998d6669b15270dba7c098f16136015bd3b1c5",
    "897b1312f230e49bc07476cf4deb5bf0c971d5ac37f980283940c4e52999c549",
    "aed09681a7f350f5a1bb1dd5a3b8837a22d506eb2029146817ec955d9dbc2939",
    "514ecf468c4eeb85198230effac612fb73348b42bcb9b27d9816a16596fb3618",
    "e71bcc321a4523a66ca248ac032c06b9e24cb084c59bc489868639ae7533f8f0",
    "3a4eeb56f8a3568f687f38f83fbe163673eb76275b79d7f32a9109c30eaa96a0",
    "f622503c0337801fd9b2007603ce73c0378b250c35b634b6c8ac2cec1fbb2456",
    "1a7a7812e77b4844bf9c6a299b409303c85199ca5dc6eac4e4f85ff10a464d96",
    "c71382760af67fdf006c4eb6b627861d5bf1978588c02825ac70206274742af0",
    "5a0dd136c2d465ac90b4293d05381d5911dcf48a878a6cf8d971d62c14700867",
    "e91dd050f85d68c32e227e5be68d3de029608179f6f83b95e5deb6263fc01c80",
    "641763ebe08e7add5686b0ed1d1e7053982aa616130939d0a09462df7dc74d05",
);
const A5_ENC: &str = concat!(
    "ab354dd589f74ee0eab7718a630cbec5df1d09058e177cd6dd141d883450ddd7",
    "0c050d88bed3d07cce23415cab411108cc30906482a71adcb134a56e978a6152",
    "a8e063b24acd1534f264f10458152a9ed4f1f32b3d480c4f2453b7fdea772014",
    "6b3ee92cf8a13a4840076f68c911c65fa3db5053fb0aabf79e64cd5e7aa71b2b",
    "9641e713ec7df552e17d5020f8721ee449b42c888e2a3f87cfd96e3a98c3e7c4",
    "cd8f647f899570f596bf17d2b6fa2cad19706d9cc3cf09493e1c7ffa0eb2a455",
    "9ae1d940fdbef97bed383e6ccfdb448d9f1a81805166b32c2af2e16878c6dc46",
    "ab43323ed9c136b925239782e3c329c31a5cf2a80faf025a80766e244605c27a",
    "fe4b624d9d8ca99b6ef5439ed1ad044b518c434385acd49f1369ded6624a2832",
    "a571ccdd70d08b3c04cb1cd3136166f9a485f536f69ec66f0293e840025ccaac",
    "42f8e5f7c9cb818076c272797047f5e50c1e9f1dab81cfb48fe4c4998b2427f0",
    "09702b145f34ad8dbc3e7ad4e4023057ba31cd02c4c0545ebf71eb02533e8eaa",
    "2b2f2690ee1407bf1f66dc5f4d836c45b82f10b720df72d237488a9af1b6dfb4",
    "741fd613379c2e211e77f7fae6b3734ad81de2d452005334857c4a3cbc82afc7",
    "428fe510495969b296d24e1a7431f557d48578cf92ae86c0392f0ba73755a9e5",
    "465c8e3495e4cd2a82d463244341e39414e26c9b242f31d2cf0e46b2aeb11dd5",
    "e56ec44834350d151344229e410faff2b2ace5c9b3fa12571db1d28da2c71334",
    "92781dac41b7a7e2bac2260fd12f56939033587824c9dfb17d41b3bceea53763",
    "193abe0c7c184d5de161ef5312f31fab42478c9a193b868e4d29b2b7624f3ebe",
    "740f393d03d843cd5327286a579fd2a6e37aca5b64f9316115d612c7781e704e",
    "a7d182701c5019975cad14fbf4ab3904d4a35acaf0be32d716a1ef5d7188fc41",
    "8ae9e60744325a3e8001655b756df94c24031c3ce32bd90c0ecdac52ca140fda",
    "d7f44d04bd0a7e2a726c54cf9793f8784a23296f65da3fd1cbc18300d503c5b2",
    "7be99b9b0e32d20b3614dc8a999f30c2779dd7886cfd486dc1c93ebcf517b521",
    "0a4359d9fa1805381f0f2261ff47de01de555d98bc1a30dda557a83007b61636",
    "abaf9041f96890f0f565eefc45859fbcd32d91b203215541227a4fcc3d95be2d",
    "db0702878caa20f2da62c4ff9fe33af591ba1ec241fbe2208e0480f8b1cca167",
    "9c096f8f5a02a33e9df445b3274ac112b43d51510135cd3f532a3379e90bb7f0",
    "cb43717e90555bb1a80924cc69577455687cceb9b1610c05839541e87ad83d79",
    "ef3ff24ace1934cfbe989691959d93ac48c716b672b370dd4c144ca1e3250870",
    "7a6ef8aa29b55759b3d054c56bee1baa6f41b84b9fc3fd681a1a1528eac57814",
    "1529836a29dda1501a49ba2455367256d2fe6f74ebb74ef9a49a94a4c6cd1dd0",
    "9810f0e9bffa69dd8c94d226d0b2977b11a35382888961004a44c60fd602e9ff",
    "4271287e9240ba96146515b9db9da60375aeeafeac1eeb764faebacd197df278",
    "17c35fe4c5c802e43349d7bc95c8b40c001449d3251c1d92ff6d5c3b08c4b27c",
);
const A5_PT: &str = concat!(
    "3432363536313735373437393230363937333230373437323735373436383263",
    "3230373437323735373436383230363236353631373537343739",
);
const A5_AAD: &str = "436f756e742d30";
const A5_CT: &str = concat!(
    "a4ab74475a498ed725f685421f67c09a4783fe76f67bd251e1e73db8eb1452df",
    "ad4df3c6453f7edecc7bb055dde561e2efd54d73a3d4f1f2f02eac90ba1e9b84",
    "ded66d43aee6393524db",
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
    assert_eq!(hex_bytes(A5_INFO).len(), 40);
    assert_eq!(hex_bytes(A5_IKM_R).len(), 32);
    assert_eq!(hex_bytes(A5_SK_RM).len(), KEM_SECRET_KEY_SIZE);
    assert_eq!(hex_bytes(A5_PK_RM).len(), XWING_PUBLIC_KEY_SIZE);
    assert_eq!(hex_bytes(A5_ENC).len(), XWING_ENC_SIZE);
    assert_eq!(hex_bytes(A5_PT).len(), 58);
    assert_eq!(hex_bytes(A5_AAD).len(), 7);
    assert_eq!(hex_bytes(A5_CT).len(), 74);
    assert_eq!(hex_bytes(XWING_SEED).len(), KEM_SECRET_KEY_SIZE);
    assert_eq!(hex_bytes(XWING_ESEED).len(), 64);
    assert_eq!(hex_bytes(XWING_PK).len(), XWING_PUBLIC_KEY_SIZE);
    assert_eq!(hex_bytes(XWING_CT).len(), XWING_ENC_SIZE);
    assert_eq!(hex_bytes(XWING_SS).len(), 32);
}

/// draft-ietf-hpke-pq-05 A.5: DeriveKeyPair(ikmR) for kem_id 25722.
#[test]
fn test_derive_keypair_matches_the_hpke_pq_a5_vector() {
    let (secret_key, public_key) = derive_keypair(KemKeyKind::XWing, &hex_bytes(A5_IKM_R)).unwrap();

    let KemSecretKey::XWing(secret_key) = secret_key else {
        panic!("expected an X-Wing secret key");
    };
    assert_eq!(hex::encode(secret_key.as_bytes()), A5_SK_RM);
    assert_eq!(hex::encode(public_key_bytes(&public_key)), A5_PK_RM);
}

/// draft-ietf-hpke-pq-05 A.5 sequence number 0: the published enc and ciphertext
/// open under the published private key, info, and aad.
#[test]
fn test_open_base_opens_the_hpke_pq_a5_encryption() {
    let secret_key = KemSecretKey::XWing(XWingSecretKey::from_bytes(
        hex_bytes(A5_SK_RM).try_into().unwrap(),
    ));

    let opened = open_base(
        &secret_key,
        &Enc::from(hex_bytes(A5_ENC)),
        &Info::from(hex_bytes(A5_INFO)),
        &Aad::from(hex_bytes(A5_AAD)),
        &Ciphertext::from(hex_bytes(A5_CT)),
    )
    .unwrap();

    assert_eq!(Plaintext::as_bytes(&opened), hex_bytes(A5_PT).as_slice());
}

/// draft-connolly-cfrg-xwing-kem-11 vector 1 (unchanged from -10): the seed derives the published key.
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

#[test]
fn test_public_key_with_out_of_range_ml_kem_coefficients_is_rejected() {
    assert!(XWingPublicKey::from_slice(&[0xFF; XWING_PUBLIC_KEY_SIZE]).is_err());
}
