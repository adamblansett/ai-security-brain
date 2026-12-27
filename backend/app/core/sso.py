"""Opt-in Enterprise OIDC (RS256/ES256) and SAML 2.0 SSO verification & RBAC mapping."""

from __future__ import annotations

import base64
import json
import re
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from xml.etree.ElementTree import Element

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.x509 import load_pem_x509_certificate
from defusedxml import ElementTree as DefusedET
from defusedxml.common import DefusedXmlException
from fastapi import HTTPException, status

from app.core.config import Settings
from app.core.security import VALID_ROLES, issue_token
from app.core.ssrf import validate_outbound_url

_ALLOWED_OIDC_ALGS = frozenset({"RS256", "ES256"})
_ROLE_PRECEDENCE: tuple[str, ...] = (
    "platform_admin",
    "msp_admin",
    "sec_approver",
    "analyst",
    "viewer",
)
_CLOCK_SKEW_SECONDS = 60
_MAX_SAML_BYTES = 256 * 1024
_FORBIDDEN_XML_RE = re.compile(r"<!\s*(DOCTYPE|ENTITY)\b", re.I)

_GROUP_ATTR_NAMES = frozenset(
    {
        "group",
        "groups",
        "role",
        "roles",
        "memberof",
        "http://schemas.xmlsoap.org/claims/group",
        "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
        "http://schemas.microsoft.com/ws/2008/06/identity/claims/role",
    }
)
_TENANT_ATTR_NAMES = frozenset({"tenant_id", "tid", "organization_id", "org_id"})


@dataclass(frozen=True)
class SsoIdentity:
    """Verified identity claims extracted from an OIDC ID token or SAML 2.0 assertion."""

    protocol: str
    actor_id: str
    role: str
    groups: list[str]
    tenant_id: str | None
    issuer: str


def _b64url_decode(raw: str) -> bytes:
    padding_str = "=" * (-len(raw) % 4)
    return base64.urlsafe_b64decode(raw + padding_str)


def _b64url_to_int(raw: str) -> int:
    return int.from_bytes(_b64url_decode(raw), "big")


def parse_group_role_map(raw_json: str) -> dict[str, str]:
    """Parse JSON mapping of IdP group names -> AegisBrain RBAC roles."""
    if not raw_json.strip():
        return {}
    try:
        parsed = json.loads(raw_json)
    except json.JSONDecodeError:
        return {}
    if not isinstance(parsed, dict):
        return {}
    clean: dict[str, str] = {}
    for k, v in parsed.items():
        role = str(v).strip()
        if isinstance(k, str) and k.strip() and role in VALID_ROLES:
            clean[k.strip().lower()] = role
    return clean


def resolve_rbac_role(groups: list[str], settings: Settings) -> str:
    """Map IdP group memberships to the highest-privilege configured AegisBrain RBAC role."""
    mapping = parse_group_role_map(settings.sso_group_role_map)
    matched: set[str] = set()
    for group in groups:
        key = group.strip().lower()
        if key in mapping:
            matched.add(mapping[key])
    for role in _ROLE_PRECEDENCE:
        if role in matched:
            return role
    default_role = settings.sso_default_role.strip()
    return default_role if default_role in VALID_ROLES else "viewer"


def get_public_sso_config(settings: Settings) -> dict[str, Any]:
    """Return non-secret SSO discovery metadata safe to expose via GET /api/v1/auth/sso/config."""
    mapping = parse_group_role_map(settings.sso_group_role_map)
    oidc_configured = bool(
        settings.sso_oidc_public_key_pem.strip()
        or settings.sso_oidc_jwks_json.strip()
        or settings.sso_oidc_jwks_url.strip()
    )
    saml_configured = bool(
        settings.sso_saml_idp_entity_id.strip() or settings.sso_saml_idp_cert_pem.strip()
    )
    return {
        "sso_enabled": settings.sso_enabled,
        "protocols": ["oidc", "saml2"],
        "oidc": {
            "configured": oidc_configured,
            "issuer": settings.sso_oidc_issuer,
            "audience": settings.sso_oidc_audience,
            "jwks_configured": bool(
                settings.sso_oidc_jwks_json.strip() or settings.sso_oidc_jwks_url.strip()
            ),
            "algorithms": sorted(_ALLOWED_OIDC_ALGS),
        },
        "saml2": {
            "configured": saml_configured,
            "sp_entity_id": settings.sso_saml_sp_entity_id,
            "idp_entity_id": settings.sso_saml_idp_entity_id,
            "signature_required": settings.sso_saml_require_signature
            or bool(settings.sso_saml_idp_cert_pem.strip()),
        },
        "default_role": (
            settings.sso_default_role if settings.sso_default_role in VALID_ROLES else "viewer"
        ),
        "role_mapping_groups": sorted(mapping.keys()),
    }


def _jwk_to_public_key(jwk: dict[str, Any]) -> rsa.RSAPublicKey | ec.EllipticCurvePublicKey:
    kty = str(jwk.get("kty", "")).upper()
    if kty == "RSA":
        n = _b64url_to_int(str(jwk["n"]))
        e = _b64url_to_int(str(jwk["e"]))
        return rsa.RSAPublicNumbers(e=e, n=n).public_key()
    if kty == "EC":
        crv = str(jwk.get("crv", ""))
        if crv != "P-256":
            raise ValueError(f"Unsupported EC curve for ES256: {crv}")
        x = _b64url_to_int(str(jwk["x"]))
        y = _b64url_to_int(str(jwk["y"]))
        return ec.EllipticCurvePublicNumbers(x=x, y=y, curve=ec.SECP256R1()).public_key()
    raise ValueError(f"Unsupported JWK key type: {kty}")


def _load_pem_public_key(pem_str: str) -> rsa.RSAPublicKey | ec.EllipticCurvePublicKey:
    pem_bytes = pem_str.strip().encode("utf-8")
    pub: Any
    if b"BEGIN CERTIFICATE" in pem_bytes:
        pub = load_pem_x509_certificate(pem_bytes).public_key()
    else:
        pub = serialization.load_pem_public_key(pem_bytes)
    if isinstance(pub, (rsa.RSAPublicKey, ec.EllipticCurvePublicKey)):
        return pub
    raise ValueError("Unsupported PEM public key type; expected RSA or EC P-256 key.")


async def _load_oidc_candidate_keys(
    settings: Settings,
    kid: str | None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> list[rsa.RSAPublicKey | ec.EllipticCurvePublicKey]:
    keys: list[rsa.RSAPublicKey | ec.EllipticCurvePublicKey] = []

    if settings.sso_oidc_public_key_pem.strip():
        keys.append(_load_pem_public_key(settings.sso_oidc_public_key_pem))

    jwks_doc: dict[str, Any] | None = None
    if settings.sso_oidc_jwks_json.strip():
        try:
            parsed = json.loads(settings.sso_oidc_jwks_json)
            if isinstance(parsed, dict):
                jwks_doc = parsed
        except json.JSONDecodeError as exc:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Invalid SSO_OIDC_JWKS_JSON configuration.",
            ) from exc
    elif settings.sso_oidc_jwks_url.strip():
        try:
            safe_url = validate_outbound_url(
                settings.sso_oidc_jwks_url.strip(),
                allow_local_orchestrator=settings.allow_local_orchestrator_urls,
                require_https_for_remote=True,
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Blocked OIDC JWKS URL: {exc}",
            ) from exc
        async with httpx.AsyncClient(timeout=6.0, transport=transport) as client:
            resp = await client.get(safe_url, headers={"Accept": "application/json"})
            if resp.status_code != 200 or not isinstance(resp.json(), dict):
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail="Failed to retrieve OIDC JWKS document.",
                )
            jwks_doc = resp.json()

    if jwks_doc is not None and isinstance(jwks_doc.get("keys"), list):
        raw_jwks = [k for k in jwks_doc["keys"] if isinstance(k, dict)]
        if kid:
            matched = [k for k in raw_jwks if str(k.get("kid", "")) == kid]
            raw_jwks = matched or raw_jwks
        for jwk in raw_jwks:
            try:
                keys.append(_jwk_to_public_key(jwk))
            except (KeyError, ValueError):
                continue

    if not keys:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="No OIDC verification keys configured.",
        )
    return keys


def _verify_jws_signature(
    alg: str,
    signing_input: bytes,
    signature: bytes,
    pub_key: rsa.RSAPublicKey | ec.EllipticCurvePublicKey,
) -> bool:
    try:
        if alg == "RS256" and isinstance(pub_key, rsa.RSAPublicKey):
            pub_key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
            return True
        if alg == "ES256" and isinstance(pub_key, ec.EllipticCurvePublicKey):
            if len(signature) == 64:
                r = int.from_bytes(signature[:32], "big")
                s = int.from_bytes(signature[32:], "big")
                der_sig = encode_dss_signature(r, s)
            else:
                der_sig = signature
            pub_key.verify(der_sig, signing_input, ec.ECDSA(hashes.SHA256()))
            return True
    except (InvalidSignature, ValueError):
        return False
    return False


async def verify_oidc_id_token(
    id_token: str,
    settings: Settings,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> SsoIdentity:
    """Verify an OIDC RS256/ES256 JWT against configured PEM/JWKS and standard claims."""
    parts = id_token.strip().split(".")
    if len(parts) != 3:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Malformed OIDC JWT."
        )
    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        signature = _b64url_decode(sig_b64)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid base64/JSON encoding in OIDC JWT.",
        ) from exc

    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid OIDC JWT structure."
        )

    alg = str(header.get("alg", ""))
    if alg not in _ALLOWED_OIDC_ALGS:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Unsupported OIDC JWT algorithm '{alg}'; allowed: {sorted(_ALLOWED_OIDC_ALGS)}",
        )

    kid = str(header["kid"]) if header.get("kid") else None
    keys = await _load_oidc_candidate_keys(settings, kid, transport=transport)
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    if not any(_verify_jws_signature(alg, signing_input, signature, key) for key in keys):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="OIDC JWT signature verification failed.",
        )

    now = int(time.time())
    exp = payload.get("exp")
    if exp is None or int(exp) < now - _CLOCK_SKEW_SECONDS:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="OIDC JWT has expired or lacks 'exp' claim.",
        )
    nbf = payload.get("nbf")
    if nbf is not None and int(nbf) > now + _CLOCK_SKEW_SECONDS:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="OIDC JWT is not yet valid ('nbf').",
        )

    issuer = str(payload.get("iss") or "").strip()
    expected_iss = settings.sso_oidc_issuer.strip()
    if expected_iss and issuer != expected_iss:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="OIDC JWT issuer mismatch.",
        )

    expected_aud = settings.sso_oidc_audience.strip()
    if expected_aud:
        raw_aud = payload.get("aud")
        aud_list = (
            [str(a) for a in raw_aud]
            if isinstance(raw_aud, list)
            else ([str(raw_aud)] if raw_aud is not None else [])
        )
        if expected_aud not in aud_list:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="OIDC JWT audience mismatch.",
            )

    actor_id = str(
        payload.get("preferred_username") or payload.get("email") or payload.get("sub") or ""
    ).strip()
    if not actor_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="OIDC JWT missing subject ('sub') claim.",
        )

    raw_groups = payload.get("groups") or payload.get("roles") or []
    if isinstance(raw_groups, list):
        groups = [str(g).strip() for g in raw_groups if str(g).strip()]
    elif isinstance(raw_groups, str) and raw_groups.strip():
        groups = [raw_groups.strip()]
    else:
        groups = []
    role = resolve_rbac_role(groups, settings)
    token_tid = payload.get("tenant_id") or payload.get("tid")
    resolved_tid = str(token_tid).strip() if token_tid else None

    return SsoIdentity(
        protocol="oidc",
        actor_id=actor_id[:120],
        role=role,
        groups=groups,
        tenant_id=resolved_tid,
        issuer=issuer,
    )


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _find_descendants(root: Element, local_name: str) -> list[Element]:
    return [el for el in root.iter() if _local_name(el.tag) == local_name]


def _parse_iso_utc(raw: str) -> datetime:
    cleaned = raw.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def _decode_saml_xml(saml_response: str) -> str:
    raw = saml_response.strip()
    if not raw:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Empty SAML 2.0 assertion."
        )
    if len(raw.encode("utf-8")) > _MAX_SAML_BYTES * 2:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="SAML 2.0 payload exceeds size limit."
        )
    if raw.startswith("<"):
        xml_str = raw
    else:
        try:
            xml_str = base64.b64decode(raw, validate=True).decode("utf-8")
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid base64 SAML 2.0 response.",
            ) from exc
    if len(xml_str.encode("utf-8")) > _MAX_SAML_BYTES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Decoded SAML 2.0 XML exceeds limit."
        )
    return xml_str


def _verify_saml_optional_signature(root: Element, settings: Settings) -> None:
    """Verify detached/embedded RSA-SHA256 SAML signature when IdP certificate is configured."""
    require_sig = settings.sso_saml_require_signature or bool(
        settings.sso_saml_idp_cert_pem.strip()
    )
    if not require_sig:
        return
    if not settings.sso_saml_idp_cert_pem.strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="SAML signature required but SSO_SAML_IDP_CERT_PEM is not configured.",
        )
    sig_vals = _find_descendants(root, "SignatureValue")
    signed_infos = _find_descendants(root, "SignedInfo")
    if not sig_vals or not signed_infos or not (sig_vals[0].text or "").strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="SAML 2.0 assertion is missing required XML Signature.",
        )
    try:
        pub_key = _load_pem_public_key(settings.sso_saml_idp_cert_pem)
        sig_bytes = base64.b64decode("".join((sig_vals[0].text or "").split()))
        signed_bytes = DefusedET.tostring(signed_infos[0], encoding="utf-8")
        if isinstance(pub_key, rsa.RSAPublicKey):
            pub_key.verify(sig_bytes, signed_bytes, padding.PKCS1v15(), hashes.SHA256())
        elif isinstance(pub_key, ec.EllipticCurvePublicKey):
            pub_key.verify(sig_bytes, signed_bytes, ec.ECDSA(hashes.SHA256()))
        else:
            raise ValueError("Unsupported IdP certificate key type")
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="SAML 2.0 XML signature verification failed.",
        ) from exc


def verify_saml2_assertion(saml_response: str, settings: Settings) -> SsoIdentity:
    """Safely parse and validate a SAML 2.0 Response/Assertion using defusedxml (anti-XXE)."""
    xml_str = _decode_saml_xml(saml_response)
    if _FORBIDDEN_XML_RE.search(xml_str):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Rejected unsafe SAML XML containing DTD/ENTITY declaration (XXE protection).",
        )

    try:
        root = DefusedET.fromstring(
            xml_str.encode("utf-8"),
            forbid_dtd=True,
            forbid_entities=True,
            forbid_external=True,
        )
    except DefusedXmlException as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Rejected unsafe SAML XML payload: {exc}",
        ) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Malformed SAML 2.0 XML payload.",
        ) from exc

    _verify_saml_optional_signature(root, settings)

    assertions = (
        [root] if _local_name(root.tag) == "Assertion" else _find_descendants(root, "Assertion")
    )
    if not assertions:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="SAML 2.0 payload does not contain an Assertion element.",
        )
    assertion = assertions[0]

    # Validate Issuer
    issuers = _find_descendants(assertion, "Issuer") or _find_descendants(root, "Issuer")
    issuer = (issuers[0].text or "").strip() if issuers else ""
    expected_idp = settings.sso_saml_idp_entity_id.strip()
    if expected_idp and issuer != expected_idp:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="SAML 2.0 Issuer mismatch.",
        )

    # Validate Conditions (NotBefore / NotOnOrAfter) and AudienceRestriction
    conditions = _find_descendants(assertion, "Conditions")
    if not conditions:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="SAML 2.0 Assertion missing required Conditions element.",
        )
    cond = conditions[0]
    not_on_or_after_raw = cond.attrib.get("NotOnOrAfter", "").strip()
    if not not_on_or_after_raw:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="SAML 2.0 Conditions missing required NotOnOrAfter timestamp.",
        )
    now = datetime.now(UTC)
    try:
        not_on_or_after = _parse_iso_utc(not_on_or_after_raw)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid SAML 2.0 NotOnOrAfter timestamp.",
        ) from exc
    if now.timestamp() >= not_on_or_after.timestamp() + _CLOCK_SKEW_SECONDS:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="SAML 2.0 Assertion has expired (NotOnOrAfter).",
        )

    not_before_raw = cond.attrib.get("NotBefore", "").strip()
    if not_before_raw:
        try:
            not_before = _parse_iso_utc(not_before_raw)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid SAML 2.0 NotBefore timestamp.",
            ) from exc
        if now.timestamp() + _CLOCK_SKEW_SECONDS < not_before.timestamp():
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="SAML 2.0 Assertion is not yet valid (NotBefore).",
            )

    expected_aud = settings.sso_saml_sp_entity_id.strip()
    audiences = [(el.text or "").strip() for el in _find_descendants(cond, "Audience")]
    if expected_aud and expected_aud not in audiences:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="SAML 2.0 Audience mismatch.",
        )

    # Extract Subject NameID
    name_ids = _find_descendants(assertion, "NameID")
    actor_id = (name_ids[0].text or "").strip() if name_ids else ""
    if not actor_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="SAML 2.0 Assertion missing Subject NameID.",
        )

    # Extract AttributeStatement groups and optional tenant_id
    groups: list[str] = []
    tenant_id: str | None = None
    for attr in _find_descendants(assertion, "Attribute"):
        attr_name = attr.attrib.get("Name", "").strip().lower()
        values = [
            (val.text or "").strip()
            for val in _find_descendants(attr, "AttributeValue")
            if (val.text or "").strip()
        ]
        if attr_name in _GROUP_ATTR_NAMES:
            groups.extend(values)
        elif attr_name in _TENANT_ATTR_NAMES and values and tenant_id is None:
            tenant_id = values[0]

    role = resolve_rbac_role(groups, settings)
    return SsoIdentity(
        protocol="saml2",
        actor_id=actor_id[:120],
        role=role,
        groups=groups,
        tenant_id=tenant_id,
        issuer=issuer,
    )


def mint_sso_session(
    identity: SsoIdentity,
    settings: Settings,
    requested_tenant_id: str | None = None,
) -> dict[str, Any]:
    """Mint a scoped AegisBrain HS256 bearer session token for a verified SSO identity."""
    if identity.tenant_id and requested_tenant_id and identity.tenant_id != requested_tenant_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Requested tenant_id does not match SSO identity tenant scope.",
        )
    effective_tid = identity.tenant_id or requested_tenant_id
    token = issue_token(
        actor_id=identity.actor_id,
        role=identity.role,
        secret_key=settings.auth_secret_key,
        tenant_id=effective_tid,
        ttl_seconds=settings.sso_session_ttl_seconds,
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "protocol": identity.protocol,
        "actor_id": identity.actor_id,
        "role": identity.role,
        "tenant_id": effective_tid,
        "groups": identity.groups,
        "issuer": identity.issuer,
        "expires_in": settings.sso_session_ttl_seconds,
    }
