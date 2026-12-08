"""
TIP at the MCP boundary (TIP for AI Agents 1.11: the MCP mapping, and Section
15.2 on signed tool and server manifests).

The standard says the MCP server is the receiving site: it verifies the
agent's signed request and mandate and signs receipts; the mandate reference
and the receipt travel in `_meta`; a mid-call confirmation uses the
multi-round-trip input_required response; gateways set policy on the
Mcp-Method header. Section 15.2 adds that the provider registers its tool
manifest as a TIP content record, the agent pins the manifest's hash when
the principal approves the tool, and the agent's signer refuses to act
through a tool whose description changed until the principal approves it
again (tool poisoning and "rug pulls").

The standard does not name the `_meta` keys. These names are this example's own:

    tip/request        the agent's signed Action Request
    tip/mandates       the mandate chain, root first
    tip/approval       a TIP Approval, on the second round trip (item 16)
    tip/anchor_ctid    the CTID of the approval's registration on TIP
    tip/challenge      the site's approval challenge (input_required)
    tip/receipt        the site-signed receipt, on every answer to tools/call
    tip/manifest       {digest, ctid} of the registered tool manifest

Messages are JSON-RPC 2.0 objects handled in process; a transport (stdio or
Streamable HTTP) would carry them unchanged. Each tool maps to one action of
this example and a resource prefix; the server rebuilds the action from the
tool call and refuses a signed request that does not match it.

License: TIPCL-1.0 (see ../../LICENSE.txt).
"""

from __future__ import annotations

import copy
from typing import Callable

import tip_agentic as ta
import tip_approval

ALLOWED_METHODS = ("initialize", "tools/list", "tools/call")


def manifest_digest(tools: list[dict]) -> str:
    """SHAKE-256 of the canonical tool list: names, descriptions, schemas and
    their TIP mapping. Any change to a description changes it."""
    return ta.shake256(ta.canonical_json(tools))


def _bound(tool: dict, arguments: dict) -> tuple[str, str, bytes | None]:
    t = tool["tip"]
    resource = t["resource_prefix"] + str(arguments.get("record", ""))
    content = arguments["text"].encode() if t["action"] in ("create", "edit") and "text" in arguments else None
    return t["action"], resource, content


def _error(mid, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}


class TipMcpServer:
    """An MCP server that is a TIP receiving site."""

    def __init__(self, gateway: ta.SiteGateway, tools: list[dict], manifest_ctid: str | None = None,
                 allowed_methods: tuple[str, ...] = ALLOWED_METHODS) -> None:
        self.gateway, self.tools, self.manifest_ctid = gateway, tools, manifest_ctid
        self.allowed_methods = allowed_methods

    def handle(self, message: dict, headers: dict | None = None) -> dict:
        mid = message.get("id")
        method = message.get("method")
        # Gateway policy on the Mcp-Method header: it must name the body's
        # method, and only listed methods pass.
        if (headers or {}).get("Mcp-Method") != method:
            return _error(mid, -32600, "Mcp-Method header does not match the request")
        if method not in self.allowed_methods:
            return _error(mid, -32601, f"method_not_allowed: {method}")
        if method == "initialize":
            return {"jsonrpc": "2.0", "id": mid, "result": {
                "protocolVersion": "2026-07-28", "serverInfo": {"name": "tip-example"},
                "_meta": {"tip/site": self.gateway.endpoint_definition()}}}
        if method == "tools/list":
            public = [{k: v for k, v in t.items()} for t in self.tools]
            return {"jsonrpc": "2.0", "id": mid, "result": {"tools": public, "_meta": {
                "tip/manifest": {"digest": manifest_digest(self.tools), "ctid": self.manifest_ctid}}}}
        return self._call(mid, message.get("params") or {})

    def _call(self, mid, params: dict) -> dict:
        tool = next((t for t in self.tools if t["name"] == params.get("name")), None)
        if tool is None:
            return _error(mid, -32602, "unknown tool")
        meta = params.get("_meta") or {}
        request, chain = meta.get("tip/request"), meta.get("tip/mandates") or []
        if not isinstance(request, dict) or not isinstance(request.get("body"), dict):
            return _error(mid, -32602, "tip/request is required")
        action, resource, content = _bound(tool, params.get("arguments") or {})
        b = request["body"]
        if b.get("action") != action or b.get("resource") != resource or \
                b.get("content_hash") != (None if content is None else ta.content_hash(content)):
            return _error(mid, -32602, "request_mismatch: the signed request is not this tool call")
        out = self.gateway.submit(request, chain, content=content, approval=meta.get("tip/approval"),
                                  anchor_ctid=meta.get("tip/anchor_ctid"))
        receipt = out["receipt"]
        rb = receipt["body"]
        meta_out = {"tip/receipt": receipt, "tip/receipt_digest": ta.record_id(receipt)}
        if rb["decision"] == "committed":
            text = self.gateway.store.get(resource, b"").decode(errors="replace") if action == "read" else "done"
            return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": text}],
                                                             "_meta": meta_out}}
        desk = self.gateway.approval_desk
        if rb["reason"].startswith("approval_required: no tip-approval/1") and desk is not None:
            # Step-up: the multi-round-trip input_required response carries the
            # site's challenge for the person's second device.
            root_issuer = (chain[0].get("body") or {}).get("issuer") if chain and isinstance(chain[0], dict) else None
            try:
                meta_out["tip/challenge"] = desk.challenge(request, root_issuer)
            except tip_approval.ChallengeRefused as refused:
                return {"jsonrpc": "2.0", "id": mid, "result": {
                    "isError": True, "content": [{"type": "text", "text": str(refused)}], "_meta": meta_out}}
            return {"jsonrpc": "2.0", "id": mid, "result": {"status": "input_required", "_meta": meta_out}}
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "isError": True, "content": [{"type": "text", "text": rb["reason"]}], "_meta": meta_out}}


class ManifestChanged(PermissionError):
    pass


class TipMcpClient:
    """The agent's side: pins the approved manifest, signs each tool call as
    an Action Request, refuses changed tools, and checks receipts."""

    def __init__(self, server: Callable[[dict, dict], dict], agent: ta.Signer, chain: list[dict],
                 site_key: str) -> None:
        self.server, self.agent, self.chain, self.site_key = server, agent, chain, site_key
        self.pinned: str | None = None
        self._tools: dict[str, dict] = {}
        self._id = 0

    def _send(self, method: str, params: dict | None = None) -> dict:
        self._id += 1
        msg = {"jsonrpc": "2.0", "id": self._id, "method": method, **({"params": params} if params else {})}
        return self.server(msg, {"Mcp-Method": method})

    def list_tools(self) -> tuple[list[dict], dict]:
        r = self._send("tools/list")["result"]
        tools, m = r["tools"], r["_meta"]["tip/manifest"]
        if manifest_digest(tools) != m["digest"]:
            raise ManifestChanged("the server's manifest digest does not match its tools")
        return tools, m

    def approve_manifest(self, tools: list[dict]) -> str:
        """Called when the principal approves the tools: pin the hash."""
        self.pinned = manifest_digest(tools)
        self._tools = {t["name"]: t for t in tools}
        return self.pinned

    def call(self, name: str, arguments: dict, now: int, base: bytes | None = None,
             step_up: Callable[[dict, dict], tuple[dict, str]] | None = None) -> dict:
        tools, _ = self.list_tools()
        if self.pinned is None or manifest_digest(tools) != self.pinned:
            raise ManifestChanged("the tools changed since the principal approved them; ask again")
        tool = self._tools[name]
        action, resource, content = _bound(tool, arguments)
        request = ta.make_request(self.agent, [ta.record_id(m) for m in self.chain], action, resource, now,
                                  content=content, base=base)
        meta = {"tip/request": request, "tip/mandates": copy.deepcopy(self.chain)}
        r = self._send("tools/call", {"name": name, "arguments": arguments, "_meta": meta})
        if "result" in r and r["result"].get("status") == "input_required" and step_up is not None:
            approval, ctid = step_up(request, r["result"]["_meta"]["tip/challenge"])
            meta.update({"tip/approval": approval, "tip/anchor_ctid": ctid})
            r = self._send("tools/call", {"name": name, "arguments": arguments, "_meta": meta})
        receipt = r.get("result", {}).get("_meta", {}).get("tip/receipt")
        if receipt is not None and (receipt["body"].get("site_key") != self.site_key
                                    or not ta._verify_record(receipt, "site_key")):
            raise PermissionError("the receipt is not signed by the site's receipt key")
        return r
