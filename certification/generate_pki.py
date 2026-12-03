#!/usr/bin/env python3
"""Genere les PKI commises dans le depot pour les plans oid4vci et fapi2.

Trois familles de fichiers JSON (PEM) sont produits dans ``certification/pki/`` :

- ``mdoc-iaca.json`` : l'IACA seule du format ``mso_mdoc`` (profil ISO
  18013-5 Table B.1), contact de documentation fixe et invariable d'un
  environnement a l'autre - c'est cette IACA qui devient
  ``credential.trust_anchor_pem`` du plan ``oid4vci-mdoc.json`` et qui est
  rechargee au boot par ``mdoc_pki_path`` (le document signer est reminte
  a chaque demarrage avec le contact de l'emetteur courant) ;
- ``credential-pki.json`` : la PKI d'emission SD-JWT (racine RSA + leaf),
  dont la racine devient ``credential.trust_anchor_pem`` du plan
  ``oid4vci.json`` et est rechargee au boot par ``credential_pki_path`` ;
- ``fapi2-client.json`` / ``fapi2-client2.json`` : les paires cle/certificat
  self-signed des clients mTLS des plans ``fapi2`` et
  ``fapi2-message-signing`` (issue #318) - l'empreinte ``certificate_hash``
  de chaque certificat est le ``tls_client_certificate_hash`` du seed
  correspondant de ``config.render.toml`` (RFC 8705 s2.1.2 : l'OP lie le
  jeton au certificat exact, ``verify_tls_client_certificate``, issue #320).

Les PEM affiches sur stdout servent a alimenter les plans (champs
``credential.trust_anchor_pem`` / ``credential.status_list_trust_anchor_pem``
des plans oid4vci, blocs ``client.mtls`` / ``client2.mtls2`` des plans fapi2).

Usage (depuis la racine du depot) :

    uv run python certification/generate_pki.py           # genere ce qui manque
    uv run python certification/generate_pki.py --force   # regenere tout

Un fichier deja present n'est jamais regenere sans ``--force`` : son PEM est
celui qui figure dans les plans, il doit donc rester stable.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import cast

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from puridentityserver.domain.authorization import der_certificate_hash
from puridentityserver.infrastructure.credential_pki import (
    FileCredentialPKIRepository,
    generate_credential_pki,
)
from puridentityserver.infrastructure.mdoc import generate_mdoc_iaca
from puridentityserver.infrastructure.mdoc_storage import FileMdocPKIRepository

#: Contact de documentation de l'IACA commise : valeur fixe, identique en
#: local et sur l'instance hebergee, pour que le PEM des plans corresponde
#: exactement a l'ancre rechargee par ``mdoc_pki_path``.
MDOC_IACA_CONTACT = "https://op.puridentityserver.example.org"

#: Clients mTLS des plans fapi2 (issue #318) : ``(fichier pki, sujet CN)`` -
#: le sujet CN est le ``CN`` des certificats auto-signes, et l'empreinte
#: ``certificate_hash`` produite ici est le ``tls_client_certificate_hash``
#: du seed correspondant dans ``config.render.toml`` (RFC 8705 s2.1.2 :
#: liaison au certificat exact, plus qu'au sujet DN - issue #320).
FAPI2_CLIENTS = (
    ("fapi2-client", "puridentityserver-fapi2-client"),
    ("fapi2-client2", "puridentityserver-fapi2-client2"),
)

#: Dossier des artefacts PKI commis.
PKI_DIR = Path(__file__).resolve().parent / "pki"


def _write(path: Path, content: str, force: bool) -> bool:
    """Ecrit un fichier s'il manque (ou si ``force``) ; ``True`` si ecrit."""
    if path.exists() and not force:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return True


def _generate_client_certificate(common_name: str) -> tuple[str, str]:
    """Genere une paire cle/certificat self-signed pour un client mTLS.

    Args:
        common_name: sujet ``CN`` du certificat (RFC 4514 sans echappement).

    Returns:
        Couple ``(cle PEM PKCS#8, certificat PEM)``.
    """
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=True,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode("ascii")
    certificate_pem = certificate.public_bytes(Encoding.PEM).decode("ascii")
    return key_pem, certificate_pem


def _certificate_hash(certificate_pem: str) -> str:
    """Empreinte base64url(SHA-256(DER)) d'un certificat PEM (RFC 8705 s2.1.2).

    Meme algorithme que ``der_certificate_hash`` cote OP : c'est la valeur
    du ``tls_client_certificate_hash`` du seed (issue #320).
    """
    certificate = x509.load_pem_x509_certificate(certificate_pem.encode("ascii"))
    der = certificate.public_bytes(Encoding.DER)
    return der_certificate_hash(der)


def main(argv: list[str] | None = None) -> int:
    """Genere les PKI de certification absentes et affiche leurs PEM.

    Args:
        argv: arguments de ligne de commande (defaut : ``sys.argv``).

    Returns:
        Code retour du processus (0).
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--force",
        action="store_true",
        help="regenere meme les fichiers existants (a reboucher dans les plans)",
    )
    args = parser.parse_args(argv)

    PKI_DIR.mkdir(parents=True, exist_ok=True)

    iaca_path = PKI_DIR / "mdoc-iaca.json"
    iaca_repo = FileMdocPKIRepository(iaca_path)
    iaca = iaca_repo.load()
    if iaca is None or args.force:
        iaca = generate_mdoc_iaca(MDOC_IACA_CONTACT)
        iaca_repo.save(iaca)
        print(f"IACA mdoc generee : {iaca_path}", file=sys.stderr)
    else:
        print(f"IACA mdoc deja presente : {iaca_path}", file=sys.stderr)
    iaca_pem = iaca.certificate.public_bytes(cast(Encoding, Encoding.PEM)).decode("ascii")
    _write(PKI_DIR / "mdoc-iaca.pem", iaca_pem, args.force)

    credential_path = PKI_DIR / "credential-pki.json"
    credential_repo = FileCredentialPKIRepository(credential_path)
    credential_pki = credential_repo.load()
    if credential_pki is None or args.force:
        credential_pki = generate_credential_pki()
        credential_repo.save(credential_pki)
        print(f"PKI credential generee : {credential_path}", file=sys.stderr)
    else:
        print(f"PKI credential deja presente : {credential_path}", file=sys.stderr)
    root_pem = credential_pki.trust_anchor_pem
    _write(PKI_DIR / "credential-root.pem", root_pem, args.force)

    for stem, common_name in FAPI2_CLIENTS:
        client_path = PKI_DIR / f"{stem}.json"
        raw = client_path.read_text(encoding="utf-8") if client_path.exists() else None
        if raw is None or args.force:
            key_pem, certificate_pem = _generate_client_certificate(common_name)
            certificate_hash = _certificate_hash(certificate_pem)
            client_path.write_text(
                json.dumps(
                    {
                        "common_name": common_name,
                        "cert": certificate_pem,
                        "key": key_pem,
                        "certificate_hash": certificate_hash,
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            print(f"Certificat client mTLS genere : {client_path}", file=sys.stderr)
        else:
            print(f"Certificat client mTLS deja present : {client_path}", file=sys.stderr)
            payload = json.loads(raw)
            key_pem, certificate_pem = str(payload["key"]), str(payload["cert"])
            # Migration idempotente (issue #320) : ajoute l'empreinte aux
            # fichiers generes avant l'existence du champ, sans regenerer le
            # certificat (il figure dans les plans et doit rester stable).
            certificate_hash = str(payload.get("certificate_hash") or "")
            if not certificate_hash:
                certificate_hash = _certificate_hash(certificate_pem)
                payload["certificate_hash"] = certificate_hash
                client_path.write_text(
                    json.dumps(payload, indent=2) + "\n",
                    encoding="utf-8",
                )
                print(
                    f"Empreinte tls_client_certificate_hash ajoutee : {client_path}",
                    file=sys.stderr,
                )
        print(f"tls_client_certificate_hash du seed {stem} dans config.render.toml :")
        print(certificate_hash)
        print(f"bloc client.mtls du plan pour {stem} :")
        print(json.dumps({"cert": certificate_pem, "key": key_pem}, indent=2))

    print("credential.trust_anchor_pem du plan oid4vci-mdoc.json (IACA) :")
    print(iaca_pem)
    print("credential.trust_anchor_pem du plan oid4vci.json (racine credential) :")
    print(root_pem)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
