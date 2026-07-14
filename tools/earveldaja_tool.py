"""e-arveldaja / e-Financials API tools.

Authentication uses the API key generated in e-arveldaja settings. Configure:

- EARVELDAJA_API_PUBLIC_KEY: public key value downloaded from e-arveldaja
- EARVELDAJA_API_KEY_ID: key identifier downloaded from e-arveldaja
- EARVELDAJA_API_KEY_PASSWORD: key password/secret downloaded from e-arveldaja
- EARVELDAJA_API_ENV: live or demo (optional; defaults to live)

The API is IP-restricted on e-arveldaja's side. The server running Hermes must
be whitelisted in the access grant.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any

from tools.registry import registry


LIVE_BASE_URL = "https://rmp-api.rik.ee/v1"
DEMO_BASE_URL = "https://demo-rmp-api.rik.ee/v1"
REQUIRED_ENV = [
    "EARVELDAJA_API_PUBLIC_KEY",
    "EARVELDAJA_API_KEY_ID",
    "EARVELDAJA_API_KEY_PASSWORD",
]


class EarveldajaConfigError(RuntimeError):
    """Raised when the e-arveldaja tool is not configured."""


def _configured() -> bool:
    return all(os.getenv(name) for name in REQUIRED_ENV)


def _base_url(environment: str | None = None) -> str:
    env = (environment or os.getenv("EARVELDAJA_API_ENV") or "live").strip().lower()
    if env in {"demo", "test", "testing"}:
        return DEMO_BASE_URL
    if env in {"live", "prod", "production"}:
        return LIVE_BASE_URL
    raise ValueError("environment must be 'live' or 'demo'")


def _load_config() -> dict[str, str]:
    missing = [name for name in REQUIRED_ENV if not os.getenv(name)]
    if missing:
        raise EarveldajaConfigError(
            "Missing e-arveldaja credentials: " + ", ".join(missing)
        )
    return {
        "public_key": os.environ["EARVELDAJA_API_PUBLIC_KEY"],
        "key_id": os.environ["EARVELDAJA_API_KEY_ID"],
        "password": os.environ["EARVELDAJA_API_KEY_PASSWORD"],
    }


def _normalise_path(path: str) -> str:
    if not path:
        raise ValueError("path is required, e.g. /clients or /sale_invoices")
    if path.startswith("http://") or path.startswith("https://"):
        parsed = urllib.parse.urlparse(path)
        path = parsed.path
    if not path.startswith("/"):
        path = "/" + path
    if not path.startswith("/v1/") and path != "/v1":
        path = "/v1" + path
    return path


def _auth_headers(path: str) -> dict[str, str]:
    cfg = _load_config()
    query_time = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    message = f"{cfg['key_id']}:{query_time}:{path}".encode("utf-8")
    digest = hmac.new(
        cfg["password"].encode("utf-8"),
        message,
        hashlib.sha384,
    ).digest()
    signature = base64.b64encode(digest).decode("ascii")
    return {
        "X-AUTH-QUERYTIME": query_time,
        "X-AUTH-KEY": f"{cfg['public_key']}:{signature}",
        "Content-Type": "application/json",
        "Accept": "application/json, application/pdf, application/xml, */*",
        "User-Agent": "Hermes-Agent e-arveldaja tool",
    }


def _parse_json_arg(value: Any, name: str) -> Any:
    if value in (None, ""):
        return None
    if isinstance(value, (dict, list)):
        return value
    if isinstance(value, str):
        try:
            return json.loads(value)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{name} must be valid JSON: {exc}") from exc
    raise ValueError(f"{name} must be a JSON string/object")


def _api_request(
    method: str,
    path: str,
    *,
    query: dict[str, Any] | None = None,
    body: Any = None,
    environment: str | None = None,
) -> dict[str, Any]:
    method = method.upper().strip()
    auth_path = _normalise_path(path)
    base = _base_url(environment)
    # Base URLs already include /v1; remove /v1 from the path for URL assembly.
    url_path = auth_path.removeprefix("/v1") or "/"
    url = base + url_path
    if query:
        clean_query = {k: v for k, v in query.items() if v is not None and v != ""}
        if clean_query:
            url += "?" + urllib.parse.urlencode(clean_query, doseq=True)

    data = None
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")

    req = urllib.request.Request(url, data=data, method=method, headers=_auth_headers(auth_path))
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read()
            content_type = resp.headers.get("content-type", "")
            result: dict[str, Any] = {
                "success": True,
                "status": resp.status,
                "url": url,
                "content_type": content_type,
            }
            if "application/json" in content_type or "text/json" in content_type:
                result["data"] = json.loads(raw.decode("utf-8")) if raw else None
            elif content_type.startswith("text/") or "xml" in content_type:
                result["text"] = raw.decode("utf-8", errors="replace")
            else:
                result["bytes"] = len(raw)
                result["body_base64"] = base64.b64encode(raw).decode("ascii")
            return result
    except urllib.error.HTTPError as exc:
        body_text = exc.read().decode("utf-8", errors="replace")
        return {
            "success": False,
            "status": exc.code,
            "url": url,
            "error": exc.reason,
            "body": body_text[:4000],
        }
    except Exception as exc:  # pragma: no cover - network/runtime guard
        return {"success": False, "url": url, "error": str(exc)}


def _handle_api_request(args: dict[str, Any], **_: Any) -> str:
    try:
        result = _api_request(
            args.get("method", "GET"),
            args.get("path", ""),
            query=_parse_json_arg(args.get("query_json"), "query_json"),
            body=_parse_json_arg(args.get("body_json"), "body_json"),
            environment=args.get("environment"),
        )
        return json.dumps(result, ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"success": False, "error": str(exc)}, ensure_ascii=False)


def _handle_create_sales_invoice(args: dict[str, Any], **_: Any) -> str:
    """Create a sales invoice draft and optionally register/deliver it.

    Deliberately requires raw invoice_payload_json so the caller has to be
    explicit about accounting fields. This avoids silently guessing invoice
    defaults that belong to the company configuration.
    """
    try:
        payload = _parse_json_arg(args.get("invoice_payload_json"), "invoice_payload_json")
        if not isinstance(payload, dict):
            raise ValueError("invoice_payload_json must be a JSON object")

        created = _api_request(
            "POST",
            "/sale_invoices",
            body=payload,
            environment=args.get("environment"),
        )
        result: dict[str, Any] = {"success": bool(created.get("success")), "created": created}
        if not created.get("success"):
            return json.dumps(result, ensure_ascii=False)

        invoice_id = None
        data = created.get("data")
        if isinstance(data, dict):
            invoice_id = data.get("id") or data.get("created_object_id")
            nested_data = data.get("data")
            if invoice_id is None and isinstance(nested_data, dict):
                invoice_id = nested_data.get("id") or nested_data.get("created_object_id")
        result["invoice_id"] = invoice_id

        if invoice_id and args.get("register"):
            result["registered"] = _api_request(
                "PATCH",
                f"/sale_invoices/{invoice_id}/register",
                environment=args.get("environment"),
            )

        # Delivery sends the invoice to the customer. Keep this opt-in.
        if invoice_id and args.get("deliver"):
            delivery_body = _parse_json_arg(args.get("delivery_payload_json"), "delivery_payload_json") or {}
            result["delivered"] = _api_request(
                "PATCH",
                f"/sale_invoices/{invoice_id}/deliver",
                body=delivery_body,
                environment=args.get("environment"),
            )

        return json.dumps(result, ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"success": False, "error": str(exc)}, ensure_ascii=False)


def _handle_create_client(args: dict[str, Any], **_: Any) -> str:
    try:
        payload = _parse_json_arg(args.get("client_payload_json"), "client_payload_json")
        if not isinstance(payload, dict):
            raise ValueError("client_payload_json must be a JSON object")
        result = _api_request("POST", "/clients", body=payload, environment=args.get("environment"))
        return json.dumps(result, ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"success": False, "error": str(exc)}, ensure_ascii=False)


def _handle_get_sales_invoice_pdf(args: dict[str, Any], **_: Any) -> str:
    try:
        invoice_id = args.get("invoice_id")
        if not invoice_id:
            raise ValueError("invoice_id is required")
        result = _api_request(
            "GET",
            f"/sale_invoices/{invoice_id}/pdf_system",
            environment=args.get("environment"),
        )
        return json.dumps(result, ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"success": False, "error": str(exc)}, ensure_ascii=False)


EARVELDAJA_API_REQUEST_SCHEMA = {
    "name": "earveldaja_api_request",
    "description": (
        "Make an authenticated e-arveldaja/e-Financials API request. Use for safe GETs "
        "or explicit low-level calls. Credentials come from EARVELDAJA_API_* env vars."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "method": {"type": "string", "description": "HTTP method: GET, POST, PATCH, DELETE, PUT."},
            "path": {"type": "string", "description": "API path, e.g. /clients or /sale_invoices/123."},
            "query_json": {"type": "string", "description": "Optional query params as JSON object."},
            "body_json": {"type": "string", "description": "Optional request body as JSON object/string."},
            "environment": {"type": "string", "description": "live or demo. Defaults to EARVELDAJA_API_ENV or live."},
        },
        "required": ["method", "path"],
    },
}

EARVELDAJA_CREATE_SALES_INVOICE_SCHEMA = {
    "name": "earveldaja_create_sales_invoice",
    "description": (
        "Create a sales invoice in e-arveldaja from an explicit SaleInvoices JSON payload. "
        "By default this creates only the invoice object; registering or delivering must be explicitly requested."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "invoice_payload_json": {
                "type": "string",
                "description": (
                    "SaleInvoices JSON payload. Required fields usually include sale_invoice_type, "
                    "cl_templates_id, clients_id, cl_countries_id, number_suffix, create_date, "
                    "journal_date, term_days, cl_currencies_id, show_client_balance, and items."
                ),
            },
            "environment": {"type": "string", "description": "live or demo. Defaults to EARVELDAJA_API_ENV or live."},
            "register": {"type": "boolean", "description": "If true, register the invoice after creation. Real accounting side effect."},
            "deliver": {"type": "boolean", "description": "If true, deliver/send the invoice after creation. Real customer-facing side effect."},
            "delivery_payload_json": {"type": "string", "description": "Optional delivery request JSON for /deliver."},
        },
        "required": ["invoice_payload_json"],
    },
}

EARVELDAJA_CREATE_CLIENT_SCHEMA = {
    "name": "earveldaja_create_client",
    "description": "Create a buyer/supplier client in e-arveldaja from an explicit Clients JSON payload.",
    "parameters": {
        "type": "object",
        "properties": {
            "client_payload_json": {
                "type": "string",
                "description": (
                    "Clients JSON payload. Required fields include is_client, is_supplier, name, "
                    "cl_code_country, is_member, send_invoice_to_email, send_invoice_to_accounting_email."
                ),
            },
            "environment": {"type": "string", "description": "live or demo. Defaults to EARVELDAJA_API_ENV or live."},
        },
        "required": ["client_payload_json"],
    },
}

EARVELDAJA_GET_SALES_INVOICE_PDF_SCHEMA = {
    "name": "earveldaja_get_sales_invoice_pdf",
    "description": "Fetch the system-generated PDF for a sales invoice. Returns base64 for binary PDF content.",
    "parameters": {
        "type": "object",
        "properties": {
            "invoice_id": {"type": "integer", "description": "Sales invoice ID."},
            "environment": {"type": "string", "description": "live or demo. Defaults to EARVELDAJA_API_ENV or live."},
        },
        "required": ["invoice_id"],
    },
}


registry.register(
    name="earveldaja_api_request",
    toolset="earveldaja",
    schema=EARVELDAJA_API_REQUEST_SCHEMA,
    handler=_handle_api_request,
    check_fn=_configured,
    requires_env=REQUIRED_ENV,
    emoji="🧾",
)

registry.register(
    name="earveldaja_create_sales_invoice",
    toolset="earveldaja",
    schema=EARVELDAJA_CREATE_SALES_INVOICE_SCHEMA,
    handler=_handle_create_sales_invoice,
    check_fn=_configured,
    requires_env=REQUIRED_ENV,
    emoji="🧾",
)

registry.register(
    name="earveldaja_create_client",
    toolset="earveldaja",
    schema=EARVELDAJA_CREATE_CLIENT_SCHEMA,
    handler=_handle_create_client,
    check_fn=_configured,
    requires_env=REQUIRED_ENV,
    emoji="🧾",
)

registry.register(
    name="earveldaja_get_sales_invoice_pdf",
    toolset="earveldaja",
    schema=EARVELDAJA_GET_SALES_INVOICE_PDF_SCHEMA,
    handler=_handle_get_sales_invoice_pdf,
    check_fn=_configured,
    requires_env=REQUIRED_ENV,
    emoji="🧾",
)
