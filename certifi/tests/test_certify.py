import base64
import hashlib
import os
import re
import ssl
import unittest

import certifi

# CVE-2023-37920: e-Tugra root certificates were removed from the Mozilla
# trust store following an investigation of e-Tugra's security issues.
# SHA-256 fingerprints of the DER-encoded certificates.
DISTRUSTED_E_TUGRA_ROOTS = {
    "b0bfd52bb0d7d9bd92bf5d4dc13da255c02c542f378365ea893911f55e55f23c":
        "E-Tugra Certification Authority",
    "ef66b0b10a3cdb9f2e3648c76bd2af18ead2bfe6f117655e28c4060da1a3f4c2":
        "E-Tugra Global Root CA RSA v3",
    "873f4685fa7f563625252e6d36bcd7f16fc24951f264e47e1b954f4908cdca13":
        "E-Tugra Global Root CA ECC v3",
}

# CVE-2024-39689: GLOBALTRUST root certificates were removed from the Mozilla
# trust store following compliance concerns with the CA's operations.
# SHA-256 fingerprints of the DER-encoded certificates.
DISTRUSTED_GLOBALTRUST_ROOTS = {
    "9a296a5182d1d451a2e37f439b74daafa267523329f90f9a0d2007c334e23c9a":
        "GLOBALTRUST 2020",
}

# CVE-2026-144304: the emSign ECC Root CA - G3 root certificate was removed
# from the Mozilla trust store (Improper Certificate Validation).
# SHA-256 fingerprints of the DER-encoded certificates.
DISTRUSTED_EMSIGN_ROOTS = {
    "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b":
        "emSign ECC Root CA - G3",
}

_PEM_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", re.DOTALL
)


def _sha256(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


class TestCertifi(unittest.TestCase):
    def test_cabundle_exists(self) -> None:
        assert os.path.exists(certifi.where())

    def test_read_contents(self) -> None:
        content = certifi.contents()
        assert "-----BEGIN CERTIFICATE-----" in content

    def test_py_typed_exists(self) -> None:
        assert os.path.exists(
            os.path.join(os.path.dirname(certifi.__file__), 'py.typed')
        )

    def test_e_tugra_roots_not_in_bundle(self) -> None:
        content = certifi.contents()
        blocks = _PEM_RE.findall(content)
        assert blocks
        fingerprints = {
            _sha256(base64.b64decode("".join(block.split())))
            for block in blocks
        }
        found = sorted(
            DISTRUSTED_E_TUGRA_ROOTS[fp]
            for fp in fingerprints & set(DISTRUSTED_E_TUGRA_ROOTS)
        )
        assert not found, "distrusted e-Tugra roots present: %s" % found
        assert "E-Tugra" not in content

    def test_e_tugra_roots_not_trusted_by_ssl_context(self) -> None:
        context = ssl.create_default_context(cafile=certifi.where())
        ca_certs = context.get_ca_certs(binary_form=True)
        assert ca_certs
        fingerprints = {_sha256(der) for der in ca_certs}
        found = sorted(
            DISTRUSTED_E_TUGRA_ROOTS[fp]
            for fp in fingerprints & set(DISTRUSTED_E_TUGRA_ROOTS)
        )
        assert not found, "SSL context trusts e-Tugra roots: %s" % found

    def test_globaltrust_roots_not_in_bundle(self) -> None:
        content = certifi.contents()
        blocks = _PEM_RE.findall(content)
        assert blocks
        fingerprints = {
            _sha256(base64.b64decode("".join(block.split())))
            for block in blocks
        }
        found = sorted(
            DISTRUSTED_GLOBALTRUST_ROOTS[fp]
            for fp in fingerprints & set(DISTRUSTED_GLOBALTRUST_ROOTS)
        )
        assert not found, "distrusted GLOBALTRUST roots present: %s" % found
        assert "GLOBALTRUST" not in content

    def test_globaltrust_roots_not_trusted_by_ssl_context(self) -> None:
        context = ssl.create_default_context(cafile=certifi.where())
        ca_certs = context.get_ca_certs(binary_form=True)
        assert ca_certs
        fingerprints = {_sha256(der) for der in ca_certs}
        found = sorted(
            DISTRUSTED_GLOBALTRUST_ROOTS[fp]
            for fp in fingerprints & set(DISTRUSTED_GLOBALTRUST_ROOTS)
        )
        assert not found, "SSL context trusts GLOBALTRUST roots: %s" % found

    def test_emsign_roots_not_in_bundle(self) -> None:
        content = certifi.contents()
        blocks = _PEM_RE.findall(content)
        assert blocks
        fingerprints = {
            _sha256(base64.b64decode("".join(block.split())))
            for block in blocks
        }
        found = sorted(
            DISTRUSTED_EMSIGN_ROOTS[fp]
            for fp in fingerprints & set(DISTRUSTED_EMSIGN_ROOTS)
        )
        assert not found, "distrusted emSign roots present: %s" % found
        assert "emSign ECC Root CA - G3" not in content

    def test_emsign_roots_not_trusted_by_ssl_context(self) -> None:
        context = ssl.create_default_context(cafile=certifi.where())
        ca_certs = context.get_ca_certs(binary_form=True)
        assert ca_certs
        fingerprints = {_sha256(der) for der in ca_certs}
        found = sorted(
            DISTRUSTED_EMSIGN_ROOTS[fp]
            for fp in fingerprints & set(DISTRUSTED_EMSIGN_ROOTS)
        )
        assert not found, "SSL context trusts emSign roots: %s" % found
