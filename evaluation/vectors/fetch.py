"""Download pinned test vectors into vectors/cache and check their SHA-256."""

import hashlib
import pathlib
import sys
import urllib.request

ACVP = (
    "https://raw.githubusercontent.com/usnistgov/ACVP-Server/"
    "975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files/{}/internalProjection.json"
)
WYCHEPROOF = (
    "https://raw.githubusercontent.com/C2SP/wycheproof/"
    "c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1/{}.json"
)
RFC10073 = (
    "https://raw.githubusercontent.com/lamps-wg/draft-composite-sigs/"
    "f0627ab34acfe1aee0abce4bee91ed2b577eab76/src/testvectors.json"
)

SOURCES = {
    "acvp-ML-DSA-keyGen-FIPS204": "e67ee6540d40e11506c3c4e3b1f79fc1cefcd49820db99fc61f87cc8ba463baf",
    "acvp-ML-DSA-sigGen-FIPS204": "72dcaf5f69853ca267ccd16af9cb40949786aca0fcfbf05d1ebeba132b93af22",
    "acvp-ML-DSA-sigVer-FIPS204": "47cdd6314c7f746d02421ffcba89d4dbc7bb875ac49e07a029fdfc26fba55437",
    "acvp-SLH-DSA-keyGen-FIPS205": "d7c53a1b6450087047b57aae83a5a51a0ac89ecdb23ebe071e83fbb69ae9d920",
    "acvp-SLH-DSA-sigGen-FIPS205": "62b42e7c27fda5de8a94aba2943ae413b59b6ea08141f3bc035b1eceae235dba",
    "acvp-SLH-DSA-sigVer-FIPS205": "a013fc2104f4ed4799d96d51141f65b965969b2cf10646626a021b6d456ce792",
    "acvp-ML-KEM-keyGen-FIPS203": "d7a62a2c3476957f56dd8d24f9004ea6776ccfe995ffe71a65bb9506dc9c7b1b",
    "acvp-ML-KEM-encapDecap-FIPS203": "a556952ce869bb89c3a3196a701dad89647c193a34c86eafb61a9d710d5b810f",
    "wycheproof-mldsa_65_verify_test": "1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034",
    "wycheproof-mldsa_65_sign_seed_test": "e26b2bb9ab8d45ed570ba6828c7e40b6fa3e1545bb8bc2c449c77531760133e0",
    "wycheproof-mldsa_65_sign_noseed_test": "a83aa58a50bad259d34e0ad626e7eacd095ee7ae80d9717c4cbe1c765edd7223",
    "wycheproof-mlkem_768_test": "c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90",
    "wycheproof-mlkem_768_keygen_seed_test": "fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4",
    "wycheproof-mlkem_768_encaps_test": "9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713",
    "wycheproof-mlkem_768_semi_expanded_decaps_test": "e4438ab7d4dd7b6ace7165e45aeed4403082f981f86300c8369f69d3d071060a",
    "wycheproof-ecdsa_secp256r1_sha256_test": "182db4f3e230f6f9fa9f800d2a614dede30284b8e8438bbfe1171905402e9332",
    "wycheproof-hkdf_sha512_test": "bb9a21f4e86041caf5d7792b030349f8ff289087f195b2fbc0fc0afc39deca6f",
    "wycheproof-aes_gcm_test": "985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7",
    "rfc10073-testvectors": "a60f697f9fd94c3cd5e4501a40c4396d9a9ffc7cf0f8a1ddd87dedbb46a7abf0",
}

CACHE = pathlib.Path(__file__).resolve().parent / "cache"


def url(name):
    if name.startswith("acvp-"):
        return ACVP.format(name.removeprefix("acvp-"))
    if name.startswith("wycheproof-"):
        return WYCHEPROOF.format(name.removeprefix("wycheproof-"))
    return RFC10073


def main():
    CACHE.mkdir(exist_ok=True)
    for name, digest in SOURCES.items():
        path = CACHE / f"{name}.json"
        if not path.exists():
            with urllib.request.urlopen(url(name), timeout=300) as reply:
                path.write_bytes(reply.read())
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            path.unlink()
            sys.exit(f"{name}: unexpected SHA-256")
        print(name)


if __name__ == "__main__":
    main()
