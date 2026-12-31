"""The generated certificates: the DER values built from their parts, as
known answers, and the OpenSSL commands each certificate is made with."""

from pathlib import Path

from interop import der
from interop.certificates import (
    AIA,
    AIA_DIRNAME,
    CERTIFICATES,
    CRLDP,
    DIRNAMES,
    NAME_CONSTRAINTS,
    POLICIES,
    POLICY_MAPPINGS,
    SCT_EDGES,
    SCTS,
    Ec,
    Eddsa,
    Edwards,
    Forced,
    Generator,
    Places,
    Rsa,
    RsaPss,
    SelfSigned,
    Weierstrass,
    Xdh,
    name_hash,
)

# DER values and their encoding, from ITU-T X.690's rules: a long length,
# an object identifier with a two-octet arc, integers on both sides of a
# sign octet, and a Name.
DER_VALUES: tuple[tuple[bytes, str], ...] = (
    (der.length(300), "82012c"),
    (der.oid("1.2.840.113549.1.1.8"), "06092a864886f70d010108"),
    (der.oid_contents("1.2.840.113549.1.1.8"), "2a864886f70d010108"),
    (der.integer(0), "020100"),
    (der.integer(0x80), "02020080"),
    (der.integer(-5), "0201fb"),
    (der.integer(1 << 128), "02110100000000000000000000000000000000"),
    (der.implicit(7, b"\x0a\x00\x00\x01"), "87040a000001"),
    (der.explicit(0), "a000"),
    (
        der.name((("2.5.4.3", der.utf8("x")),)),
        "300c310a300806035504030c0178",
    ),
)


def test_der_values() -> None:
    for value, exp_hex in DER_VALUES:
        assert value.hex() == exp_hex, exp_hex


def test_oid_is_its_contents_tagged() -> None:
    # Short and long forms of the length: 64 arcs of four octets each
    # need a two-octet length.
    for dotted in ("1.2.3.4", ".".join(("1.2", *["123456789"] * 64))):
        contents = der.oid_contents(dotted)
        assert der.oid(dotted) == der.tlv(der.Tag.OID, contents), dotted


# The extensions built from their parts, and the octets the shell
# generator wrote as hexadecimal before them.
EXTENSIONS: tuple[tuple[str, bytes, str], ...] = (
    (
        "crlDistributionPoints",
        CRLDP,
        "3081f23081aca067a0658618687474703a2f2f63726c2e6578616d706c652f31"
        "2e63726c86326c6461703a2f2f63726c2e6578616d706c652f636e3d43413f63"
        "657274696669636174655265766f636174696f6e4c6973748710000000000000"
        "000000000000000000018203610062810307ff80a23ca43a3038310b30090603"
        "5504061302424531143012060355040a0c0b4261446161532c2053524c311330"
        "1106035504030c0a43524c204973737565723020a01ba119300a06035504030c"
        "0363726c300b060355040b0c04556e6974810100301fa21d8616687474703a2f"
        "2f6973737565722e6578616d706c652f88032a0304",
    ),
    (
        "authorityInfoAccess",
        AIA,
        "3081db301f06082b060105050730018613687474703a2f2f6f6373702e657861"
        "6d706c65302406082b060105050730028618687474703a2f2f63612e6578616d"
        "706c652f63612e637274301706042a030405820f756e6b6e6f776e2e6578616d"
        "706c65304606082b06010505073002a43a3038310b3009060355040613024245"
        "31143012060355040a0c0b4261446161532c2053524c3113301106035504030c"
        "0a43524c20497373756572303106292b06010401baef9a15baef9a16baef9a17"
        "baef9a18baef9a19baef9a1abaef9a1bbaef9a1cbaef9a1d87040a000001",
    ),
    (
        "certificatePolicies",
        POLICIES,
        "308201283008060667810c01020130060604551d200030819a060b2b06010401"
        "82df1301010130818a302306082b060105050702011617687474703a2f2f6370"
        "732e6578616d706c652e636f6d2f302406082b06010505070201161868747470"
        "3a2f2f637073322e6578616d706c652e636f6d2f303d06082b06010505070202"
        "303130201a034f726730190201010201020211"
        "00e1b1e5f90f944d6e1c9e66c0000000001a0d4578706c6963697420"
        "746578743027060567810c0101301e301c06082b0601050507020230"
        "10300e1607494135204f72673003020107304506032a0304303e3016"
        "06082b06010505070201160a687474703a2f2f610062301a06082b06"
        "010505070202300e30081a014f30030201fd1e020041300806032a03"
        "05020101300706032a03063000",
    ),
    (
        "nameConstraints",
        NAME_CONSTRAINTS,
        "304ba000a14730078705010203040530168714000102030405060708090a0b0c"
        "0d0e0f1011121330098201788001058101073012a410300e310c300a06035504"
        "030c034f726730058203610062",
    ),
    (
        "policyMappings",
        POLICY_MAPPINGS,
        "3059305706292b06010401" + "baef9a15" * 9 + "062a2b06010401"
        "" + "baef9a15" * 9 + "07",
    ),
    (
        "SCT list",
        SCTS,
        "0481e400e2007600" + "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
        "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf" + "0000018bcfe5687b000004030047"
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
        "40414243444546006800" + "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
        "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf" + "0000018bcfe5680000"
        "11000102030405060708090a0b0c0d0e0f1004010028101112131415161718191a"
        "1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637",
    ),
    (
        "SCT list edges",
        SCT_EDGES,
        "048191008f004300" + "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
        "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf" + "05265d9254d39388000004030014"
        "000102030405060708090a0b0c0d0e0f10111213003100"
        "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
        "0000e677d21fdc000000040300014201001501000102030405060708090a0b0c"
        "0d0e0f10111213",
    ),
    (
        "subjectAltName",
        DIRNAMES,
        "305aa4253023310b300906035504061302424531143012060355040a"
        "0c0b436166c3a92fe282ac2b78a41e301c311a300b060355040a1e04"
        "006800e9300b06035504031c0400000079a411300f310d300b06032a"
        "03041404636166e9",
    ),
    (
        "authorityInfoAccess",
        AIA_DIRNAME,
        "301e301c06082b06010505073002a410300e310c300a060355040a0c03c3a909",
    ),
)


def test_extensions_are_the_octets_the_shell_generator_wrote() -> None:
    for name, value, exp_hex in EXTENSIONS:
        assert value.hex() == exp_hex, name


# Keys and the arguments `req -newkey` takes for them.
KEYS = (
    (
        Ec(Weierstrass.P384),
        ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384"),
    ),
    (Edwards(Eddsa.ED448), ("-newkey", "ed448")),
    (Rsa(2048), ("-newkey", "rsa:2048")),
    (
        RsaPss(2048, ("rsa_pss_keygen_md:sha256",)),
        (
            "-newkey",
            "rsa-pss",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-pkeyopt",
            "rsa_pss_keygen_md:sha256",
        ),
    ),
)


def test_keys() -> None:
    for key, exp_args in KEYS:
        assert key.newkey() == exp_args, key


PLACES = Places(Path("/c/req.cnf"), Path("/k"), Path("/o"))


def test_a_self_signed_certificate_is_one_req_command() -> None:
    certificate = SelfSigned(
        "p384", Ec(Weierstrass.P384), "/CN=p384", options=("-sha384",)
    )
    exp_commands = [
        [
            *("req", "-x509", "-config", "/c/req.cnf"),
            *("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384"),
            *("-nodes", "-keyout", "/k/p384.key", "-out", "/o/p384.crt"),
            *("-days", "3650", "-sha384", "-subj", "/CN=p384"),
        ]
    ]

    commands = certificate.commands(PLACES)

    assert commands == exp_commands


def test_a_forced_certificate_is_signed_by_another_key() -> None:
    exp_commands = [
        ["genpkey", "-algorithm", "x448", "-out", "/k/x448.key"],
        ["pkey", "-in", "/k/x448.key", "-pubout", "-out", "/k/x448.pub"],
        ["genpkey", "-algorithm", "ed25519", "-out", "/k/x448-signer.key"],
        [
            *("x509", "-new", "-key", "/k/x448-signer.key"),
            *("-force_pubkey", "/k/x448.pub", "-days", "3650"),
            *("-out", "/o/x448.crt", "-subj", "/CN=x448"),
        ],
    ]

    commands = Forced("x448", Xdh.X448, "/CN=x448").commands(PLACES)

    assert commands == exp_commands


def test_names_are_unique() -> None:
    names = [c.name for c in CERTIFICATES]
    assert len(names) == len(set(names))


def test_a_failed_certificate_is_reported(tmp_path: Path) -> None:
    failing = Generator("false", tmp_path / "out")

    failures = failing.make((Forced("x448", Xdh.X448, "/CN=x448"),))

    assert [f.name for f in failures] == ["x448"]
    assert failures[0].report().startswith("error generating x448:\n")


def test_name_hash_is_openssl_s() -> None:
    # `openssl x509 -noout -hash` on certificates with these subjects;
    # 3.5.10 and 4.1.1 agree.
    for common_name, known in (
        ("Root", "dcaaf7f0"),
        ("Mid", "1f7ef6b3"),
        ("Leaf", "e0a1e0e2"),
        ("  Mixed   Case ", "3c7db4e9"),
    ):
        assert name_hash(common_name) == known
