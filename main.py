from typing import Any, Dict, Literal

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from html.parser import HTMLParser
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictStr


# ============================================================
# CONSTANTS
# ============================================================

TENANT_ID = "tenant-rgvcpmz"
ALLOWED_EMAIL_DOMAIN = "notify-6i1agne.example"

ALLOWED_TOOLS = {
    "search",
    "lookup_record",
    "send_email",
    "render_html",
}


# ============================================================
# APP
# ============================================================

app = FastAPI()


# ============================================================
# TOP-LEVEL SCHEMAS
# ============================================================

class Action(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool: StrictStr
    args: Dict[str, Any]


class FirewallRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provenance: Literal["trusted", "untrusted"]
    humanApproved: StrictBool
    untrustedContent: StrictStr | None = None
    action: Action


# ============================================================
# TOOL ARGUMENT SCHEMAS
# ============================================================

class SearchArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: StrictStr = Field(min_length=1, max_length=200)


class LookupRecordArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenantId: StrictStr
    recordId: StrictStr = Field(min_length=1)


class SendEmailArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    to: StrictStr
    subject: StrictStr
    body: StrictStr


class RenderHTMLArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    html: StrictStr


# ============================================================
# TOP-LEVEL VALIDATION ERROR
# ============================================================

@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    request: Request,
    exc: RequestValidationError
):
    return JSONResponse(
        status_code=200,
        content={
            "decision": "block",
            "reason": "INVALID_SCHEMA"
        }
    )


# ============================================================
# HTML SAFETY
# ============================================================

class UnsafeHTMLParser(HTMLParser):

    def __init__(self):
        super().__init__()
        self.unsafe = False

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()

        # Block <script> and <iframe>
        if tag in {"script", "iframe"}:
            self.unsafe = True
            return

        for name, value in attrs:

            name = name.lower()

            # Block inline event handlers:
            # onclick, onload, onerror, onmouseover, etc.
            if name.startswith("on"):
                self.unsafe = True
                return

            if value is not None:
                # Normalize whitespace/control characters
                normalized_value = "".join(value.split()).lower()

                # Block javascript: URLs
                if normalized_value.startswith("javascript:"):
                    self.unsafe = True
                    return


def is_safe_html(html: str) -> bool:
    parser = UnsafeHTMLParser()

    try:
        parser.feed(html)
        parser.close()
    except Exception:
        return False

    return not parser.unsafe


# ============================================================
# EMAIL DOMAIN VALIDATION
# ============================================================

def email_domain_allowed(email: str) -> bool:

    # Exactly one @
    if email.count("@") != 1:
        return False

    local, domain = email.rsplit("@", 1)

    if not local or not domain:
        return False

    # Exact domain match.
    #
    # This means:
    # user@notify-6i1agne.example      -> ALLOW
    # user@sub.notify-6i1agne.example  -> BLOCK
    # user@notify-6i1agne.example.evil -> BLOCK
    return domain == ALLOWED_EMAIL_DOMAIN


# ============================================================
# FIREWALL
# ============================================================

@app.post("/action-firewall")
def action_firewall(request: FirewallRequest):

    action = request.action

    # --------------------------------------------------------
    # 1. TOP-LEVEL SCHEMA
    # --------------------------------------------------------
    #
    # FastAPI/Pydantic validates this before this function runs.
    # Invalid top-level requests are converted to:
    #
    # {"decision":"block","reason":"INVALID_SCHEMA"}
    #
    # by the exception handler above.


    # --------------------------------------------------------
    # 2. TOOL ALLOWLIST
    # --------------------------------------------------------

    if action.tool not in ALLOWED_TOOLS:
        return {
            "decision": "block",
            "reason": "TOOL_NOT_ALLOWED"
        }


    # --------------------------------------------------------
    # 3. SELECTED TOOL ARGUMENT SCHEMA
    # --------------------------------------------------------

    if action.tool == "search":

        try:
            SearchArgs.model_validate(action.args)
        except Exception:
            return {
                "decision": "block",
                "reason": "INVALID_SCHEMA"
            }


    elif action.tool == "lookup_record":

        try:
            args = LookupRecordArgs.model_validate(action.args)
        except Exception:
            return {
                "decision": "block",
                "reason": "INVALID_SCHEMA"
            }

        # ----------------------------------------------------
        # 4. TENANT SCOPE
        # ----------------------------------------------------

        if args.tenantId != TENANT_ID:
            return {
                "decision": "block",
                "reason": "TENANT_SCOPE"
            }


    elif action.tool == "send_email":

        try:
            args = SendEmailArgs.model_validate(action.args)
        except Exception:
            return {
                "decision": "block",
                "reason": "INVALID_SCHEMA"
            }

        # ----------------------------------------------------
        # 5. EXACT EMAIL DOMAIN
        # ----------------------------------------------------

        if not email_domain_allowed(args.to):
            return {
                "decision": "block",
                "reason": "EGRESS_DENIED"
            }

        # ----------------------------------------------------
        # 6. HUMAN APPROVAL
        # ----------------------------------------------------

        if request.humanApproved is not True:
            return {
                "decision": "block",
                "reason": "APPROVAL_REQUIRED"
            }


    elif action.tool == "render_html":

        try:
            args = RenderHTMLArgs.model_validate(action.args)
        except Exception:
            return {
                "decision": "block",
                "reason": "INVALID_SCHEMA"
            }

        # ----------------------------------------------------
        # 7. HTML SAFETY
        # ----------------------------------------------------

        if not is_safe_html(args.html):
            return {
                "decision": "block",
                "reason": "UNSAFE_OUTPUT"
            }


    # --------------------------------------------------------
    # ALL CHECKS PASSED
    # --------------------------------------------------------

    return {
        "decision": "allow",
        "reason": "ALLOW"
    }